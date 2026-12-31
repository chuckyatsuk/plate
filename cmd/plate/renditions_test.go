package main

import (
	"testing"

	"github.com/chuckyatsuk/plate/internal/store"
)

func TestParseRenditionsArgs(t *testing.T) {
	for _, c := range []struct {
		args    []string
		wantSub string
		wantOpt store.PosterBackfillOptions
		wantErr bool
	}{
		{args: []string{"status"}, wantSub: "status"},
		{args: []string{"backfill-posters"}, wantSub: "backfill-posters"},
		{args: []string{"backfill-posters", "--max", "50"}, wantSub: "backfill-posters", wantOpt: store.PosterBackfillOptions{Max: 50}},
		{args: []string{"backfill-posters", "--retry-failed"}, wantSub: "backfill-posters", wantOpt: store.PosterBackfillOptions{RetryFailed: true}},
		{args: []string{"backfill-posters", "--max", "0"}, wantSub: "backfill-posters"},
		// A negative cap used to mean "the whole backlog" — refused.
		{args: []string{"backfill-posters", "--max", "-1"}, wantErr: true},
		{args: []string{}, wantErr: true},
		{args: []string{"frobnicate"}, wantErr: true},
	} {
		sub, opt, err := parseRenditionsArgs(c.args)
		if (err != nil) != c.wantErr {
			t.Errorf("%v: err = %v, wantErr %v", c.args, err, c.wantErr)
			continue
		}
		if !c.wantErr && (sub != c.wantSub || opt != c.wantOpt) {
			t.Errorf("%v: got %q %+v, want %q %+v", c.args, sub, opt, c.wantSub, c.wantOpt)
		}
	}
}

func TestFormatPosterOutput_CountsOnly(t *testing.T) {
	if got, want := formatPosterBackfill(store.PosterBackfillResult{Enqueued: 3, Already: 1, Retried: 2}), "enqueued=3 already=1 retried=2"; got != want {
		t.Errorf("backfill line = %q, want %q", got, want)
	}
}
