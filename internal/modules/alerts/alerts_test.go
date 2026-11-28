package alerts

import "testing"

func TestLevelRankAndLevelsAtOrAbove(t *testing.T) {
	if LevelRank("debug") >= LevelRank("info") || LevelRank("info") >= LevelRank("warning") ||
		LevelRank("warning") >= LevelRank("error") || LevelRank("error") >= LevelRank("fatal") {
		t.Fatalf("unexpected level ordering")
	}
	if LevelRank("unknown") != 0 {
		t.Fatalf("expected 0 for unknown level")
	}

	got := LevelsAtOrAbove("error")
	if len(got) != 2 || got[0] != "error" || got[1] != "fatal" {
		t.Fatalf("LevelsAtOrAbove(error) = %v, want [error fatal]", got)
	}
	gotAll := LevelsAtOrAbove("debug")
	if len(gotAll) != 5 {
		t.Fatalf("LevelsAtOrAbove(debug) = %v, want 5 levels", gotAll)
	}
}

func TestMatchesEventFilters(t *testing.T) {
	prod := "production"
	rule := AlertRule{
		Environment: &prod,
		MinLevel:    "error",
		Tags:        map[string]string{"service": "payments", "region": "ao-lua"},
	}

	if !MatchesEvent(rule, "production", "fatal", map[string]string{"service": "payments", "region": "ao-lua", "extra": "ok"}) {
		t.Fatalf("expected fatal event with matching env & tags to match")
	}
	if MatchesEvent(rule, "staging", "error", map[string]string{"service": "payments", "region": "ao-lua"}) {
		t.Fatalf("expected staging env to be rejected")
	}
	if MatchesEvent(rule, "production", "warning", map[string]string{"service": "payments", "region": "ao-lua"}) {
		t.Fatalf("expected warning below min_level=error to be rejected")
	}
	if MatchesEvent(rule, "production", "error", map[string]string{"service": "payments"}) {
		t.Fatalf("expected missing required tag to be rejected")
	}
	if MatchesEvent(rule, "production", "error", map[string]string{"service": "payments", "region": "eu-west"}) {
		t.Fatalf("expected mismatched tag value to be rejected")
	}

	// Nil environment matches any environment.
	anyEnvRule := AlertRule{MinLevel: "warning"}
	if !MatchesEvent(anyEnvRule, "staging", "warning", nil) {
		t.Fatalf("expected nil environment rule to match any environment")
	}
}

func TestSanitizeRuleTagsLimits(t *testing.T) {
	tooMany := map[string]string{"a": "1", "b": "2", "c": "3", "d": "4", "e": "5", "f": "6"}
	if _, err := sanitizeRuleTags(tooMany); err == nil {
		t.Fatalf("expected error for > %d tags", MaxRuleTags)
	}
	okTags := map[string]string{"a": "1", "b": "2", "c": "3", "d": "4", "e": "5"}
	if _, err := sanitizeRuleTags(okTags); err != nil {
		t.Fatalf("expected 5 tags to succeed, got %v", err)
	}
}
