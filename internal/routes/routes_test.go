package routes

import "testing"

func TestParseAndMatch(t *testing.T) {
	template, err := Parse("/orders/{order-id}/items")
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	params, ok := Match(template, "/orders/ord%5F123/items")
	if !ok {
		t.Fatal("Match() did not match a parameter segment")
	}
	if got := params["param1"]; got != "ord_123" {
		t.Fatalf("param = %q, want ord_123", got)
	}
	if _, ok := Match(template, "/orders/ord%2F123/items"); ok {
		t.Fatal("Match() accepted an encoded slash in a parameter")
	}
	if _, ok := Match(template, "/orders//items"); ok {
		t.Fatal("Match() accepted an empty segment")
	}
}

func TestTrailingSlashIsCanonicalized(t *testing.T) {
	withSlash, err := Parse("/vulnerabilities/api/v2/order/")
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	withoutSlash, err := Parse("/vulnerabilities/api/v2/order")
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if !Overlap(withSlash, withoutSlash) {
		t.Fatal("trailing-slash route should overlap the canonical route")
	}
	for _, path := range []string{
		"/vulnerabilities/api/v2/order",
		"/vulnerabilities/api/v2/order/",
	} {
		if _, ok := Match(withSlash, path); !ok {
			t.Errorf("Match(%q) did not match the trailing-slash template", path)
		}
	}
	if _, ok := Match(withSlash, "/vulnerabilities/api/v2/order//"); ok {
		t.Fatal("Match() accepted a repeated trailing slash")
	}
}

func TestParseRejectsPartialParameters(t *testing.T) {
	for _, path := range []string{"orders", "/orders/{id}.json", "/orders/{}", "/orders//x", "/orders?x=1"} {
		if _, err := Parse(path); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", path)
		}
	}
}

func TestOverlapAndMethodSemantics(t *testing.T) {
	left, _ := Parse("/orders/{id}")
	right, _ := Parse("/orders/{orderId}")
	literal, _ := Parse("/orders/current")
	if !Overlap(left, right) || !Overlap(left, literal) {
		t.Fatal("parameter routes should overlap")
	}
	if Overlap(left, mustParse(t, "/customers/{id}")) {
		t.Fatal("different literal roots must not overlap")
	}
	if !MethodsOverlap("GET", "HEAD") {
		t.Fatal("GET and HEAD must overlap")
	}
	if !MethodsOverlap("OPTIONS", "POST") {
		t.Fatal("implicit OPTIONS must be treated conservatively")
	}
	if MethodsOverlap("GET", "POST") {
		t.Fatal("GET and POST must not overlap")
	}
}

func TestSpecificRoutesDoNotCollideWithParameterRoutes(t *testing.T) {
	literal := mustParse(t, "/attempts/export.csv")
	parameter := mustParse(t, "/attempts/{attemptId}")
	if !Overlap(literal, parameter) {
		t.Fatal("literal and parameter routes should match a common path")
	}
	if !MoreSpecific(literal, parameter) || MoreSpecific(parameter, literal) {
		t.Fatal("literal route should be more specific than parameter route")
	}
	if Ambiguous(literal, parameter) {
		t.Fatal("literal and parameter routes must not be ambiguous")
	}
}

func TestEquivalentParameterRoutesRemainAmbiguous(t *testing.T) {
	left := mustParse(t, "/orders/{id}")
	right := mustParse(t, "/orders/{orderId}")
	duplicate := mustParse(t, "/orders/export.csv")
	otherDuplicate, err := Parse("/orders/export.csv")
	if err != nil {
		t.Fatal(err)
	}
	if !Ambiguous(left, right) {
		t.Fatal("equivalent parameter routes must be ambiguous")
	}
	if !Ambiguous(duplicate, otherDuplicate) {
		t.Fatal("duplicate literal routes must be ambiguous")
	}
}

func mustParse(t *testing.T, path string) Template {
	t.Helper()
	template, err := Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	return template
}
