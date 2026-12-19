package whodis

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// Reconstruct the signed owner before using the ordinary signature verifier.
// Its suffix identifies the candidate closest encloser (RFC 5155 section 8.8).
func (v *dnssecValidator) validateWildcard(ctx context.Context, records []mdns.RR, sig *mdns.RRSIG, response *mdns.Msg) (string, string) {
	owner := mdns.CanonicalName(sig.Hdr.Name)
	n := int(sig.Labels)
	if n >= mdns.CountLabel(owner) || n < mdns.CountLabel(sig.SignerName) || sig.TypeCovered == mdns.TypeDS || sig.TypeCovered == mdns.TypeDNSKEY {
		return "bogus", "invalid wildcard signature labels"
	}
	ce := owner
	for mdns.CountLabel(ce) > n {
		ce = parentDNSZone(ce)
	}
	literal := *sig
	literal.Hdr.Name = wildcardOwner(ce)
	set := make([]mdns.RR, len(records))
	for i, r := range records {
		set[i] = mdns.Copy(r)
		set[i].Header().Name = literal.Hdr.Name
	}
	state, detail := v.validateAnswerSet(ctx, set, []*mdns.RRSIG{&literal}, nil, 0)
	if state != "secure" {
		return state, detail
	}
	q := mdns.Question{Name: owner, Qtype: sig.TypeCovered, Qclass: sig.Hdr.Class}
	return v.validateDenial(ctx, q, response, mdns.CanonicalName(sig.SignerName), ce, 0)
}

func wildcardOwner(zone string) string {
	return mdns.Fqdn("*." + strings.TrimSuffix(zone, "."))
}

// One proof must come from one authenticated zone and one NSEC3 chain.
type denialProof struct {
	zone   string
	plain  []*mdns.NSEC
	hashed []*mdns.NSEC3
}

// An alias chain may include proofs from multiple zones. Prefer the most
// specific enclosing signer, excluding the child itself for parent-side DS.
func denialZone(q mdns.Question, sets map[string][]mdns.RR, sigs map[string][]*mdns.RRSIG) string {
	var zone string
	for key, signatures := range sigs {
		if len(sets[key]) == 0 {
			continue
		}
		for _, sig := range signatures {
			if sig.TypeCovered != mdns.TypeNSEC && sig.TypeCovered != mdns.TypeNSEC3 {
				continue
			}
			signer := mdns.CanonicalName(sig.SignerName)
			if !signerCovers(sig) || !mdns.IsSubDomain(signer, q.Name) || (q.Qtype == mdns.TypeDS && signer == q.Name) {
				continue
			}
			if zone == "" || mdns.CountLabel(signer) > mdns.CountLabel(zone) {
				zone = signer
			}
		}
	}
	return zone
}

func (v *dnssecValidator) validateDenial(ctx context.Context, q mdns.Question, msg *mdns.Msg, zone, ce string, depth int) (string, string) {
	q.Name = mdns.CanonicalName(q.Name)
	sets, sigs := signedAnswerSets(&mdns.Msg{Answer: msg.Ns})
	if zone == "" {
		zone = denialZone(q, sets, sigs)
	}
	proof := denialProof{zone: zone}
	for _, key := range slices.Sorted(maps.Keys(sets)) {
		set := sets[key]
		h := set[0].Header()
		if h.Rrtype != mdns.TypeNSEC && h.Rrtype != mdns.TypeNSEC3 {
			continue
		}
		var eligible []*mdns.RRSIG
		for _, sig := range sigs[key] {
			if mdns.CanonicalName(sig.SignerName) == zone {
				eligible = append(eligible, sig)
			}
		}
		if len(eligible) == 0 {
			continue
		}
		if len(set) != 1 || h.Class != q.Qclass || len(proof.plain)+len(proof.hashed) >= 32 {
			return "bogus", "invalid denial RRset"
		}
		if state, detail := v.validateAnswerSet(ctx, set, eligible, nil, depth); state != "secure" {
			return state, detail
		}
		switch rr := set[0].(type) {
		case *mdns.NSEC:
			if !mdns.IsSubDomain(proof.zone, rr.NextDomain) {
				return "bogus", "NSEC interval leaves signer zone"
			}
			proof.plain = append(proof.plain, rr)
		case *mdns.NSEC3:
			if rr.Hash != mdns.SHA1 || rr.Iterations > 2500 {
				return "indeterminate", "unsupported NSEC3 hash or iteration cost"
			}
			if !proof.addHash(rr) {
				return "bogus", "invalid or inconsistent NSEC3 parameters"
			}
		}
	}
	// NXDOMAIN after a wildcard CNAME applies only to its final target.
	nx := ce == "" && msg.Rcode == mdns.RcodeNameError
	var state string
	switch {
	case len(proof.plain) > 0 && len(proof.hashed) > 0:
		return "bogus", "mixed NSEC and NSEC3 proofs in the same zone"
	case len(proof.plain) > 0:
		state = proof.nsecState(q, nx, ce)
	case len(proof.hashed) > 0:
		state = proof.nsec3State(q, nx, ce)
	default:
		return "indeterminate", "no authenticated denial of existence"
	}
	if state == "" {
		return "bogus", "signed denial does not prove the response"
	}
	return state, "validated signed denial of existence"
}

func (p *denialProof) addHash(rr *mdns.NSEC3) bool {
	if parentDNSZone(rr.Hdr.Name) != p.zone || rr.Flags > 1 {
		return false
	}
	for _, s := range []string{hashLabel(rr), strings.ToUpper(rr.NextDomain)} {
		if len(s) != 32 || strings.Trim(s, "0123456789ABCDEFGHIJKLMNOPQRSTUV") != "" {
			return false
		}
	}
	if len(p.hashed) > 0 {
		first := p.hashed[0]
		if first.Iterations != rr.Iterations || !strings.EqualFold(first.Salt, rr.Salt) {
			return false
		}
	}
	p.hashed = append(p.hashed, rr)
	return true
}

func delegationBitmap(types []uint16) bool {
	return slices.Contains(types, mdns.TypeNS) && !slices.Contains(types, mdns.TypeSOA)
}

func ancestorDenialState(types []uint16, q mdns.Question, nx bool) string {
	if !nx && q.Qtype == mdns.TypeDS && delegationBitmap(types) {
		return noDataState(types, q.Qtype)
	}
	return ""
}

func wildcardNoDataState(types []uint16, t uint16) string {
	// A synthesized wildcard cannot establish a delegation.
	if delegationBitmap(types) {
		return ""
	}
	return noDataState(types, t)
}

func noDataState(types []uint16, t uint16) string {
	if t == mdns.TypeANY || slices.Contains(types, t) || (t != mdns.TypeCNAME && (slices.Contains(types, mdns.TypeCNAME) || slices.Contains(types, mdns.TypeDNAME))) {
		return ""
	}
	if delegationBitmap(types) {
		if t == mdns.TypeDS {
			return "insecure"
		}
		return ""
	}
	return "secure"
}

// Compare wire labels from the root outwards, ignoring label length octets
// and folding ASCII case, including escaped octets (RFC 4034 section 6.1).
func canonicalLabels(name string) [][]byte {
	wire := make([]byte, 255)
	_, err := mdns.PackDomainName(mdns.Fqdn(name), wire, 0, nil, false)
	if err != nil {
		return nil
	}
	var labels [][]byte
	for wire[0] != 0 {
		size := int(wire[0]) + 1
		label := wire[1:size]
		for i, b := range label {
			if b >= 'A' && b <= 'Z' {
				label[i] += 32
			}
		}
		labels = append(labels, label)
		wire = wire[size:]
	}
	slices.Reverse(labels)
	return labels
}

func compareDNSNames(a, b string) int {
	return slices.CompareFunc(canonicalLabels(a), canonicalLabels(b), bytes.Compare)
}

// Both endpoints are excluded, including the single-owner circular case.
func inDenialInterval(owner, name, next string, compare func(string, string) int) bool {
	a, b := compare(owner, name), compare(name, next)
	if compare(owner, next) < 0 {
		return a < 0 && b < 0
	}
	return a < 0 || b < 0
}

func (p denialProof) nsecMatch(name string) (*mdns.NSEC, bool) {
	covered, endpoint := false, false
	for _, rr := range p.plain {
		if strings.EqualFold(rr.Hdr.Name, name) {
			return rr, false
		}
		if strings.EqualFold(rr.NextDomain, name) {
			endpoint = true
		}
		if inDenialInterval(rr.Hdr.Name, name, rr.NextDomain, compareDNSNames) {
			covered = true
		}
	}
	return nil, covered && !endpoint
}

func (p denialProof) nsecState(q mdns.Question, nx bool, wildCE string) string {
	ce := p.zone
	for _, rr := range p.plain {
		owner := rr.Hdr.Name
		if !strings.EqualFold(owner, q.Name) && mdns.IsSubDomain(owner, q.Name) && (delegationBitmap(rr.TypeBitMap) || slices.Contains(rr.TypeBitMap, mdns.TypeDNAME)) {
			return ancestorDenialState(rr.TypeBitMap, q, nx)
		}
		for _, endpoint := range []string{owner, rr.NextDomain} {
			ancestor := q.Name
			for !mdns.IsSubDomain(ancestor, endpoint) {
				ancestor = parentDNSZone(ancestor)
			}
			if mdns.CountLabel(ancestor) > mdns.CountLabel(ce) {
				ce = ancestor
			}
		}
	}
	exact, covered := p.nsecMatch(q.Name)
	if exact != nil && !nx && wildCE == "" {
		return noDataState(exact.TypeBitMap, q.Qtype)
	}
	if !covered {
		return ""
	}
	if ce == q.Name {
		// A descendant proves an empty non-terminal.
		if !nx && wildCE == "" {
			return "secure"
		}
		return ""
	}
	if wildCE != "" {
		if mdns.IsSubDomain(ce, wildCE) {
			return "secure"
		}
		return ""
	}
	wildcard, absent := p.nsecMatch(wildcardOwner(ce))
	if nx && absent {
		for _, rr := range p.plain {
			if mdns.IsSubDomain(wildcardOwner(ce), rr.NextDomain) || mdns.IsSubDomain(wildcardOwner(ce), rr.Hdr.Name) {
				return ""
			}
		}
		return "secure"
	}
	if !nx && wildcard != nil {
		return wildcardNoDataState(wildcard.TypeBitMap, q.Qtype)
	}
	return ""
}

func hashLabel(rr *mdns.NSEC3) string {
	label, _, _ := strings.Cut(rr.Hdr.Name, ".")
	return strings.ToUpper(label)
}

func (p denialProof) hashMatch(name string) (exact, cover *mdns.NSEC3) {
	first := p.hashed[0]
	hash := mdns.HashName(name, first.Hash, first.Iterations, first.Salt)
	if hash == "" {
		return nil, nil
	}
	for _, rr := range p.hashed {
		owner, next := hashLabel(rr), strings.ToUpper(rr.NextDomain)
		if owner == hash {
			return rr, nil
		}
		if inDenialInterval(owner, hash, next, strings.Compare) {
			cover = rr
		}
	}
	return nil, cover
}

func (p denialProof) nsec3State(q mdns.Question, nx bool, wildCE string) string {
	name := q.Name
	var next *mdns.NSEC3
	for {
		exact, cover := p.hashMatch(name)
		if exact != nil && name == q.Name {
			if nx || wildCE != "" {
				return ""
			}
			return noDataState(exact.TypeBitMap, q.Qtype)
		}
		if exact != nil && (delegationBitmap(exact.TypeBitMap) || slices.Contains(exact.TypeBitMap, mdns.TypeDNAME)) {
			return ancestorDenialState(exact.TypeBitMap, q, nx)
		}
		if exact != nil || name == wildCE {
			break
		}
		if name == p.zone {
			return ""
		}
		next = cover
		name = parentDNSZone(name)
	}
	if next == nil {
		return ""
	}
	// Opt-Out may hide a closer unsigned delegation. The rest of the
	// wildcard or NXDOMAIN proof must still hold (RFC 5155 §§8.4, 8.8).
	state := "secure"
	if next.Flags&1 != 0 {
		state = "insecure"
	}
	if wildCE != "" {
		if wildCE == name {
			return state
		}
		return ""
	}
	wildcard, cover := p.hashMatch(wildcardOwner(name))
	if nx && cover != nil {
		return state
	}
	if !nx && q.Qtype == mdns.TypeDS && state == "insecure" {
		return state
	}
	if !nx && wildcard != nil && wildcardNoDataState(wildcard.TypeBitMap, q.Qtype) == "secure" {
		return state
	}
	return ""
}

// DNSSECDSInfo is the common DS representation for RDAP and DNS.
type DNSSECDSInfo struct {
	KeyTag     uint16 `json:"key_tag" yaml:"key_tag"`
	Algorithm  uint8  `json:"algorithm" yaml:"algorithm"`
	DigestType uint8  `json:"digest_type" yaml:"digest_type"`
	Digest     string `json:"digest" yaml:"digest"`
}

// DNSSECKeyInfo includes key material so matching verifies the full digest.
type DNSSECKeyInfo struct {
	KeyTag    uint16 `json:"key_tag" yaml:"key_tag"`
	Algorithm uint8  `json:"algorithm" yaml:"algorithm"`
	Flags     uint16 `json:"flags" yaml:"flags"`
	Protocol  uint8  `json:"protocol" yaml:"protocol"`
	PublicKey string `json:"public_key" yaml:"public_key"`
}

func dnsFinding(id string, severity Severity, title, owner, detail string) Finding {
	return Finding{ID: id, Severity: severity, Title: title, Summary: owner + " — " + detail, Evidence: map[string]string{"owner": owner, "detail": detail}}
}

func dsInfo(d mdns.DS) DNSSECDSInfo {
	return DNSSECDSInfo{d.KeyTag, d.Algorithm, d.DigestType, d.Digest}
}

func dsSet(records []DNSSECDSInfo) []string {
	var values []string
	for _, d := range records {
		values = append(values, fmt.Sprintf("%d %d %d %s", d.KeyTag, d.Algorithm, d.DigestType, strings.ToUpper(strings.Join(strings.Fields(d.Digest), ""))))
	}
	return uniqueStrings(values)
}

// CrossCheckDNSSECDelegation compares complete DS sets independent of case
// and ordering. A nil slice means that source was unavailable.
func CrossCheckDNSSECDelegation(zone string, rdapDS, dnsDS []DNSSECDSInfo, dnskeys []DNSSECKeyInfo) []Finding {
	zone = mdns.CanonicalName(zone)
	var findings []Finding
	rdap, parent := dsSet(rdapDS), dsSet(dnsDS)
	if rdapDS != nil && dnsDS != nil && !slices.Equal(rdap, parent) {
		findings = append(findings, dnsFinding("dnssec.rdap_ds_mismatch", SeverityWarning, "RDAP and parent DS records differ", zone, fmt.Sprintf("RDAP %v, DNS %v", rdap, parent)))
	}
	if dnskeys == nil {
		return findings
	}
	var mismatched []DNSSECDSInfo
	for _, ds := range dnsDS {
		matched := slices.ContainsFunc(dnskeys, func(k DNSSECKeyInfo) bool {
			if k.Algorithm != ds.Algorithm {
				return false
			}
			if k.PublicKey == "" {
				return k.KeyTag == ds.KeyTag
			}
			if k.Protocol == 0 {
				k.Protocol = 3
			}
			key := mdns.DNSKEY{Hdr: mdns.RR_Header{Name: zone, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET}, Flags: k.Flags, Protocol: k.Protocol, Algorithm: k.Algorithm, PublicKey: k.PublicKey}
			return matchesAnyDS(&key, []mdns.DS{{KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: strings.Join(strings.Fields(ds.Digest), "")}})
		})
		if !matched {
			mismatched = append(mismatched, ds)
		}
	}
	if len(mismatched) > 0 {
		findings = append(findings, dnsFinding("dnssec.ds_dnskey_mismatch", SeverityError, "Parent DS has no matching child DNSKEY", zone, strings.Join(dsSet(mismatched), ", ")))
	}
	return findings
}

// DNSSECHygiene summarizes observed records separately from validation state.
type DNSSECHygiene struct {
	WeakAlgorithms           []string  `json:"weak_algorithms,omitempty" yaml:"weak_algorithms,omitempty"`
	WeakDSDigests            []string  `json:"weak_ds_digests,omitempty" yaml:"weak_ds_digests,omitempty"`
	ExcessiveNSEC3Iterations bool      `json:"excessive_nsec3_iterations" yaml:"excessive_nsec3_iterations"`
	MaxNSEC3Iterations       uint16    `json:"max_nsec3_iterations" yaml:"max_nsec3_iterations"`
	NearExpirySignatures     []string  `json:"near_expiry_signatures,omitempty" yaml:"near_expiry_signatures,omitempty"`
	CDSConsistency           string    `json:"cds_consistency" yaml:"cds_consistency"`
	Findings                 []Finding `json:"findings,omitempty" yaml:"findings,omitempty"`
}

type delegationKeys struct {
	ds, cds         []DNSSECDSInfo
	keys, childKeys []*mdns.DNSKEY
}

func (d delegationKeys) consistent() bool {
	if len(d.cds) > 0 && len(d.ds) > 0 && !slices.Equal(dsSet(d.cds), dsSet(d.ds)) {
		return false
	}
	for _, ds := range d.cds {
		record := mdns.DS{KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: ds.Digest}
		for _, keys := range [][]*mdns.DNSKEY{d.keys, d.childKeys} {
			if len(keys) > 0 && !slices.ContainsFunc(keys, func(key *mdns.DNSKEY) bool { return matchesAnyDS(key, []mdns.DS{record}) }) {
				return false
			}
		}
	}
	for _, child := range d.childKeys {
		if len(d.keys) > 0 && !slices.ContainsFunc(d.keys, func(k *mdns.DNSKEY) bool {
			return k.Flags == child.Flags && k.Protocol == child.Protocol && k.Algorithm == child.Algorithm && k.PublicKey == child.PublicKey
		}) {
			return false
		}
		for _, records := range [][]DNSSECDSInfo{d.ds, d.cds} {
			if len(records) > 0 && !slices.ContainsFunc(records, func(ds DNSSECDSInfo) bool {
				return matchesAnyDS(child, []mdns.DS{{KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: ds.Digest}})
			}) {
				return false
			}
		}
	}
	return true
}

func (h *DNSSECHygiene) observe(rr mdns.RR, d *delegationKeys, now time.Time) {
	var algo, digest uint8
	name := mdns.CanonicalName(rr.Header().Name)
	switch r := rr.(type) {
	case *mdns.DS:
		algo, digest = r.Algorithm, r.DigestType
		d.ds = append(d.ds, dsInfo(*r))
	case *mdns.CDS:
		algo, digest = r.Algorithm, r.DigestType
		d.cds = append(d.cds, dsInfo(r.DS))
	case *mdns.DNSKEY:
		algo = r.Algorithm
		d.keys = append(d.keys, r)
	case *mdns.CDNSKEY:
		algo = r.Algorithm
		d.childKeys = append(d.childKeys, &r.DNSKEY)
	case *mdns.NSEC3:
		h.MaxNSEC3Iterations = max(h.MaxNSEC3Iterations, r.Iterations)
	case *mdns.RRSIG:
		algo = r.Algorithm
		expiration := time.Unix(int64(r.Expiration), 0).UTC()
		if remaining := expiration.Sub(now); remaining <= 48*time.Hour {
			level := SeverityWarning
			if remaining <= 24*time.Hour {
				level = SeverityError
			}
			detail := fmt.Sprintf("%s key %d expires %s", dnsTypeName(r.TypeCovered), r.KeyTag, expiration.Format(time.RFC3339))
			h.NearExpirySignatures = append(h.NearExpirySignatures, name+" "+detail)
			h.Findings = append(h.Findings, dnsFinding("dnssec.signature_expiry", level, "RRSIG expired or expires within 48 hours", name, detail))
		}
	}
	switch algo {
	case 3, 5, 6, 7:
		value := fmt.Sprintf("%s (%d)", mdns.AlgorithmToString[algo], algo)
		h.WeakAlgorithms = append(h.WeakAlgorithms, value)
		h.Findings = append(h.Findings, dnsFinding("dnssec.weak_algorithm", SeverityWarning, "Weak DNSSEC algorithm", name, value))
	}
	if digest == 1 {
		h.WeakDSDigests = append(h.WeakDSDigests, "SHA-1")
		h.Findings = append(h.Findings, dnsFinding("dnssec.weak_digest", SeverityWarning, "Weak DS digest", name, "SHA-1"))
	}
}

// EvaluateDNSSECHygiene works with stored messages even when raw wire data
// was omitted. Only DNSSEC record types need presentation-format decoding.
func EvaluateDNSSECHygiene(messages []DNSMessage, now time.Time) *DNSSECHygiene {
	h := &DNSSECHygiene{CDSConsistency: "absent"}
	owners := map[string]*delegationKeys{}
	for _, m := range messages {
		for _, section := range [][]DNSRecord{m.Answer, m.Authority} {
			for _, r := range section {
				switch r.Type {
				case "DS", "CDS", "DNSKEY", "CDNSKEY", "NSEC3", "RRSIG":
				default:
					continue
				}
				name := mdns.CanonicalName(r.Name)
				rr, err := mdns.NewRR(name + " IN " + r.Type + " " + r.Value)
				if err != nil || rr == nil {
					continue
				}
				if owners[name] == nil {
					owners[name] = new(delegationKeys)
				}
				h.observe(rr, owners[name], now)
			}
		}
	}
	for name, d := range owners {
		if len(d.cds)+len(d.childKeys) == 0 {
			continue
		}
		if !d.consistent() {
			h.CDSConsistency = "mismatch"
			h.Findings = append(h.Findings, dnsFinding("dnssec.cds_mismatch", SeverityWarning, "Child delegation signals differ from active records", name, "Check CDS and CDNSKEY against DS and DNSKEY"))
		} else if len(d.keys)+len(d.ds) == 0 && (len(d.cds) == 0 || len(d.childKeys) == 0) && h.CDSConsistency != "mismatch" {
			h.CDSConsistency = "unverified"
		} else if h.CDSConsistency == "absent" {
			h.CDSConsistency = "consistent"
		}
	}
	if h.MaxNSEC3Iterations > 0 {
		h.ExcessiveNSEC3Iterations = true
		h.Findings = append(h.Findings, dnsFinding("dnssec.nsec3_iterations", SeverityWarning, "NSEC3 iterations exceed RFC 9276 guidance", "NSEC3", fmt.Sprintf("maximum %d", h.MaxNSEC3Iterations)))
	}
	h.WeakAlgorithms = uniqueStrings(h.WeakAlgorithms)
	h.WeakDSDigests = uniqueStrings(h.WeakDSDigests)
	h.NearExpirySignatures = uniqueStrings(h.NearExpirySignatures)
	slices.SortFunc(h.Findings, func(a, b Finding) int { return strings.Compare(a.ID+a.Summary, b.ID+b.Summary) })
	h.Findings = slices.CompactFunc(h.Findings, func(a, b Finding) bool { return a.ID == b.ID && a.Summary == b.Summary })
	return h
}

func (p *nativeDNSProvider) attachHygiene(result *DNSOperationResult, requested bool) {
	h := EvaluateDNSSECHygiene(result.Messages, p.dnssecCache.currentTime())
	if requested || len(h.Findings) > 0 || h.CDSConsistency != "absent" || slices.ContainsFunc(result.Messages, func(m DNSMessage) bool {
		switch m.Type {
		case "DNSKEY", "DS", "CDS", "CDNSKEY", "NSEC3", "RRSIG":
			return true
		}
		return false
	}) {
		result.DNSSECHygiene = h
	}
}
