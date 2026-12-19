package whodis

import "testing"

func TestParseSubjectUsesOperationSpecificGrammar(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		operation  Operation
		canonical  string
		registered string
	}{
		{name: "URL registration", input: "https://www.example.co.uk/path", operation: OperationRegistration, canonical: "www.example.co.uk", registered: "example.co.uk"},
		{name: "service owner", input: "_sip._tcp.Example.COM", operation: OperationDNSQuery, canonical: "_sip._tcp.example.com"},
		{name: "wildcard", input: "*.example.com", operation: OperationDNSQuery, canonical: "*.example.com"},
		{name: "root", input: ".", operation: OperationDNSQuery, canonical: "."},
		{name: "reverse", input: "192.0.2.1", operation: OperationDNSQuery, canonical: "1.2.0.192.in-addr.arpa."},
		{name: "delegated inventory zone", input: "Delegated.Sub.Example.COM", operation: OperationDNSInventory, canonical: "delegated.sub.example.com"},
		{name: "delegated transfer zone", input: "Delegated.Sub.Example.COM", operation: OperationDNSTransfer, canonical: "delegated.sub.example.com"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			subject, err := ParseSubject(test.input, test.operation)
			if err != nil {
				t.Fatal(err)
			}
			if subject.Canonical != test.canonical || subject.RegistrationDomain != test.registered {
				t.Fatalf("subject = %#v", subject)
			}
		})
	}
}

func TestParseSubjectRejectsActiveOperationForIPAddress(t *testing.T) {
	if _, err := ParseSubject("192.0.2.1", OperationInspect); err == nil {
		t.Fatal("inspect accepted an IP address")
	}
}

func TestParseSubjectDistinguishesASPrefixDomainsFromASNs(t *testing.T) {
	tests := []struct {
		input      string
		canonical  string
		kind       SubjectKind
		registered string
	}{
		{input: "askjeeves.com", canonical: "askjeeves.com", kind: SubjectRegistrableDomain, registered: "askjeeves.com"},
		{input: "https://askjeeves.com/search", canonical: "askjeeves.com", kind: SubjectRegistrableDomain, registered: "askjeeves.com"},
		{input: "aspen.com", canonical: "aspen.com", kind: SubjectRegistrableDomain, registered: "aspen.com"},
		{input: "as15169.com", canonical: "as15169.com", kind: SubjectRegistrableDomain, registered: "as15169.com"},
		{input: "ASbogus", canonical: "asbogus", kind: SubjectRegistrableDomain, registered: "asbogus"},
		{input: "AS", canonical: "as", kind: SubjectRegistrableDomain, registered: "as"},
		{input: "as.", canonical: "as", kind: SubjectRegistrableDomain, registered: "as"},
		{input: "AS15169", canonical: "15169", kind: SubjectASN},
		{input: "as007", canonical: "7", kind: SubjectASN},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			subject, err := ParseSubject(test.input, OperationRegistration)
			if err != nil {
				t.Fatal(err)
			}
			if subject.Canonical != test.canonical || subject.Kind != test.kind || subject.RegistrationDomain != test.registered {
				t.Fatalf("ParseSubject(%q) = %#v", test.input, subject)
			}
		})
	}
	for _, input := range []string{"as4294967296", "AS99999999999"} {
		if _, err := ParseSubject(input, OperationRegistration); err == nil {
			t.Errorf("ParseSubject(%q) accepted an invalid ASN literal", input)
		}
	}
}

func TestParseSubjectUsesICANNOnlyPublicSuffix(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		operation  Operation
		canonical  string
		registered string
	}{
		{name: "github pages private suffix", input: "foo.github.io", operation: OperationRegistration, canonical: "foo.github.io", registered: "github.io"},
		{name: "deep github pages subdomain", input: "a.b.foo.github.io", operation: OperationRegistration, canonical: "a.b.foo.github.io", registered: "github.io"},
		{name: "github.io apex", input: "github.io", operation: OperationRegistration, canonical: "github.io", registered: "github.io"},
		{name: "herokuapp private suffix", input: "app.herokuapp.com", operation: OperationRegistration, canonical: "app.herokuapp.com", registered: "herokuapp.com"},
		{name: "blogspot private suffix", input: "site.blogspot.com", operation: OperationRegistration, canonical: "site.blogspot.com", registered: "blogspot.com"},
		{name: "blogspot under multi-label ICANN TLD", input: "site.blogspot.co.uk", operation: OperationRegistration, canonical: "site.blogspot.co.uk", registered: "blogspot.co.uk"},
		{name: "multi-label private suffix", input: "bucket.s3.amazonaws.com", operation: OperationRegistration, canonical: "bucket.s3.amazonaws.com", registered: "amazonaws.com"},
		{name: "ICANN multi-label TLD apex", input: "example.co.uk", operation: OperationRegistration, canonical: "example.co.uk", registered: "example.co.uk"},
		{name: "ICANN multi-label TLD subdomain", input: "www.example.co.uk", operation: OperationRegistration, canonical: "www.example.co.uk", registered: "example.co.uk"},
		{name: "URL with private suffix", input: "https://foo.github.io/org/repo", operation: OperationInspect, canonical: "foo.github.io", registered: "github.io"},
		{name: "unmanaged TLD", input: "www.example.test", operation: OperationRegistration, canonical: "www.example.test", registered: "example.test"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			subject, err := ParseSubject(test.input, test.operation)
			if err != nil {
				t.Fatal(err)
			}
			if subject.Canonical != test.canonical || subject.RegistrationDomain != test.registered || subject.Kind != SubjectRegistrableDomain {
				t.Fatalf("ParseSubject(%q) = %#v, want canonical=%q registration_domain=%q", test.input, subject, test.canonical, test.registered)
			}
		})
	}
}

func TestEntityTargetsAreRegistrationOnly(t *testing.T) {
	for input, canonical := range map[string]string{
		"abc-arin": "ABC-ARIN", "RIPE-NCC-HM-MNT": "RIPE-NCC-HM-MNT", "ORG-TEST1-RIPE": "ORG-TEST1-RIPE", "NIC-APNIC": "NIC-APNIC", "id-rcode3": "ID-RCODE3",
	} {
		target, err := ParseTarget(input)
		if err != nil || target.Kind != KindEntity || target.Canonical != canonical {
			t.Fatalf("target %s: %#v %v", input, target, err)
		}
		subject, err := ParseSubject(input, OperationRegistration)
		if err != nil || subject.Kind != SubjectEntity || subjectTarget(subject) != target {
			t.Fatalf("subject %s: %#v %v", input, subject, err)
		}
		dns, err := ParseSubject(input, OperationDNSQuery)
		if err != nil || dns.Kind != SubjectDNSName {
			t.Fatalf("DNS %s: %#v %v", input, dns, err)
		}
	}
	for _, input := range []string{"foo-arin.net", "example.com-ARIN", "nice-name", "unknown-MNT", "-ARIN", "X--ARIN", "X!-RIPE", "abc-ARIN.", "AS123", "192.0.2.0/24", "2001:db8::1", "ABC-UNKNOWN", "x y-ARIN"} {
		if target, _ := ParseTarget(input); target.Kind == KindEntity {
			t.Errorf("unexpected entity target %q", input)
		}
		if subject, _ := ParseSubject(input, OperationRegistration); subject.Kind == SubjectEntity {
			t.Errorf("unexpected entity subject %q", input)
		}
	}
}
