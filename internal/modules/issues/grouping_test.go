package issues_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Yhanko/vigia/internal/modules/issues"
)

func TestComputeGroupingV1(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	t.Run("same error on different line numbers produces 1 fingerprint", func(t *testing.T) {
		ev1 := []byte(`{"exception":{"values":[{"type":"TypeError","value":"Cannot read property 'id' of undefined","stacktrace":{"frames":[{"filename":"/app/src/checkout.ts","function":"handlePay","lineno":42,"colno":10,"in_app":true}]}}]}}`)
		ev2 := []byte(`{"exception":{"values":[{"type":"TypeError","value":"Cannot read property 'id' of undefined","stacktrace":{"frames":[{"filename":"/srv/releases/v2/src/checkout.ts","function":"handlePay","lineno":99,"colno":4,"in_app":true}]}}]}}`)

		g1 := issues.ComputeGrouping(ev1, now)
		g2 := issues.ComputeGrouping(ev2, now)
		if g1.Fingerprint != g2.Fingerprint {
			t.Fatalf("expected identical fingerprint across line/path changes")
		}
		if g1.GroupingVersion != "v1" {
			t.Fatalf("expected grouping version v1, got %q", g1.GroupingVersion)
		}
		if g1.Title != "TypeError: Cannot read property 'id' of undefined" {
			t.Fatalf("unexpected title: %q", g1.Title)
		}
	})

	t.Run("same JS error across different bundler build hashes produces 1 fingerprint", func(t *testing.T) {
		jsBuild1 := []byte(`{"exception":{"values":[{"type":"ReferenceError","value":"x is not defined","stacktrace":{"frames":[{"filename":"https://cdn.vigia.ao/assets/app.9f8e7d6c.js?v=1","function":"renderCard","in_app":true}]}}]}}`)
		jsBuild2 := []byte(`{"exception":{"values":[{"type":"ReferenceError","value":"x is not defined","stacktrace":{"frames":[{"filename":"https://cdn.vigia.ao/assets/app.1a2b3c4d.js?v=2","function":"renderCard","in_app":true}]}}]}}`)

		g1 := issues.ComputeGrouping(jsBuild1, now)
		g2 := issues.ComputeGrouping(jsBuild2, now)
		if g1.Fingerprint != g2.Fingerprint {
			t.Fatalf("expected identical fingerprint across JS build hashes")
		}
	})

	t.Run("different errors produce different fingerprints", func(t *testing.T) {
		pyErr := []byte(`{"exception":{"values":[{"type":"KeyError","value":"'user_id'","stacktrace":{"frames":[{"module":"app.views.orders","function":"create_order","in_app":true}]}}]}}`)
		goErr := []byte(`{"exception":{"values":[{"type":"*errors.errorString","value":"timeout","stacktrace":{"frames":[{"module":"github.com/acme/pay","function":"Charge","in_app":true}]}}]}}`)

		if issues.ComputeGrouping(pyErr, now).Fingerprint == issues.ComputeGrouping(goErr, now).Fingerprint {
			t.Fatal("different errors unexpectedly collided")
		}
	})

	t.Run("message normalization groups dynamic UUIDs, numbers, emails and IPs", func(t *testing.T) {
		m1 := []byte(`{"message":"Failed order 12345 for user alice@vigia.ao from 10.0.0.1 ref 550e8400-e29b-41d4-a716-446655440000"}`)
		m2 := []byte(`{"message":"Failed order 99999 for user bob@vigia.ao from 192.168.1.5 ref 11111111-2222-3333-4444-555555555555"}`)

		if issues.ComputeGrouping(m1, now).Fingerprint != issues.ComputeGrouping(m2, now).Fingerprint {
			t.Fatal("expected normalized messages with different IDs/emails/IPs/UUIDs to group together")
		}
	})

	t.Run("custom fingerprint supports {{ default }} expansion", func(t *testing.T) {
		base := []byte(`{"exception":{"values":[{"type":"DBError","value":"deadlock","stacktrace":{"frames":[{"module":"db","function":"Exec","in_app":true}]}}]}}`)
		withDefaultA := []byte(`{"fingerprint":["{{ default }}","shard-a"],"exception":{"values":[{"type":"DBError","value":"deadlock","stacktrace":{"frames":[{"module":"db","function":"Exec","in_app":true}]}}]}}`)
		withDefaultB := []byte(`{"fingerprint":["{{ default }}","shard-b"],"exception":{"values":[{"type":"DBError","value":"deadlock","stacktrace":{"frames":[{"module":"db","function":"Exec","in_app":true}]}}]}}`)

		gBase := issues.ComputeGrouping(base, now)
		gA := issues.ComputeGrouping(withDefaultA, now)
		gB := issues.ComputeGrouping(withDefaultB, now)
		if gBase.Fingerprint == gA.Fingerprint || gA.Fingerprint == gB.Fingerprint {
			t.Fatal("custom fingerprint with {{ default }} + suffix must split issues")
		}
	})
}

// TestComputeGroupingAcceptsListShapedException: sentry-go sends
// "exception" as a bare list. It must get a real title and must not group
// unrelated Go errors together.
func TestComputeGroupingAcceptsListShapedException(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	listA := []byte(`{"platform":"go","exception":[{"type":"*errors.errorString","value":"CheckoutTimeout: gateway did not answer","stacktrace":{"frames":[{"module":"main","function":"pay","in_app":true}]}}]}`)
	objA := []byte(`{"platform":"go","exception":{"values":[{"type":"*errors.errorString","value":"CheckoutTimeout: gateway did not answer","stacktrace":{"frames":[{"module":"main","function":"pay","in_app":true}]}}]}}`)
	listB := []byte(`{"platform":"go","exception":[{"type":"*pgconn.PgError","value":"deadlock detected","stacktrace":{"frames":[{"module":"store","function":"save","in_app":true}]}}]}`)

	gA, gObj, gB := issues.ComputeGrouping(listA, now), issues.ComputeGrouping(objA, now), issues.ComputeGrouping(listB, now)
	if gA.Title == "Untitled Error" || gA.Title == "" {
		t.Fatalf("list-shaped exception got title %q", gA.Title)
	}
	if gA.Fingerprint != gObj.Fingerprint || gA.Title != gObj.Title {
		t.Fatalf("list and object shapes must group identically: %q vs %q", gA.Title, gObj.Title)
	}
	if gA.Fingerprint == gB.Fingerprint {
		t.Fatal("two different Go errors must not share a fingerprint")
	}

	threads := []byte(`{"message":"hang","threads":[{"stacktrace":{"frames":[{"module":"w","function":"loop","in_app":true}]}}]}`)
	if g := issues.ComputeGrouping(threads, now); g.Title == "Untitled Error" {
		t.Fatalf("list-shaped threads payload got title %q", g.Title)
	}
}

func TestTitleAndCulpritKeepCharactersWhole(t *testing.T) {
	long := "a" + strings.Repeat("ã", 600) // every even limit falls inside a character
	raw, err := json.Marshal(map[string]any{"message": long, "culprit": long})
	if err != nil {
		t.Fatal(err)
	}
	g := issues.ComputeGrouping(raw, time.Now())
	if !utf8.ValidString(g.Title) || !utf8.ValidString(g.Culprit) {
		t.Errorf("half a character: title valid %v, culprit valid %v", utf8.ValidString(g.Title), utf8.ValidString(g.Culprit))
	}
}
