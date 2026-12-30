package ui

import (
	"strings"
	"testing"
	"time"

	"pawlice/rules"
)

// What is copied is complete, and the short view of the bubble says when it
// is not.
func TestCopyTextAndViews(t *testing.T) {
	long := "tool.exe /c echo " + strings.Repeat("some long harmless text that keeps going ", 12) + "the-very-end"
	a := &rules.Alert{ID: "1-1", Level: 3, Score: 72, RuleID: "DEMO", Mitre: "T1204", Time: time.Now(), Source: "Run box",
		Title: "A title", Explain: "An explanation.", Evidence: long, Advice: "Some advice.",
		Also: []string{"one", "two", "three"}}
	text := CopyText(a)
	for _, want := range []string{"A title", "An explanation.", "the-very-end", "+ three", "Some advice.", "rule DEMO", "score 72/100", "T1204"} {
		if !strings.Contains(text, want) {
			t.Errorf("copied text lacks %q:\n%s", want, text)
		}
	}
	short := RenderAlertView(a, 0, 1, 0, AlertView{})
	full := RenderAlertView(a, 0, 1, 0, AlertView{Full: true})
	if !short.Truncated || full.Truncated {
		t.Errorf("truncated: short %v, full %v", short.Truncated, full.Truncated)
	}
	if full.Img.Bounds().Dy() <= short.Img.Bounds().Dy() {
		t.Error("the full view must be taller")
	}
	if short.Copy.Empty() || !short.Copy.In(short.Bubble) {
		t.Errorf("Copy button %v not inside the bubble %v", short.Copy, short.Bubble)
	}
	if st := RenderAlertView(a, 0, 1, 0, AlertView{Static: true}); !st.Copy.Empty() {
		t.Error("a static picture has no Copy button")
	}
	// nothing to cut: nothing to expand
	a.Evidence, a.Also = "short", nil
	if RenderAlertView(a, 0, 1, 0, AlertView{}).Truncated {
		t.Error("a short alert is not truncated")
	}
}
