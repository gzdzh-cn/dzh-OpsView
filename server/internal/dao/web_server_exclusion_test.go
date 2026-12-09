package dao

import (
	"errors"
	"testing"

	"opsview/internal/model"
)

func TestWebServerReservationSurvivesUninstall(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	create := func(engine string) (model.Resource, error) {
		r := model.Resource{Kind: "instance", Name: engine, Config: model.Config{"software": engine, "version": "1"}}
		err := s.Create(&r)
		return r, err
	}
	type result struct {
		resource model.Resource
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, engine := range []string{"nginx", "caddy"} {
		go func() {
			<-start
			r, err := create(engine)
			results <- result{r, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	var occupied *model.WebServerOccupied
	if first.err != nil || !errors.As(second.err, &occupied) || occupied.ResourceID != first.resource.ID {
		t.Fatalf("expected exactly one occupied Web entry: %v / %v", first.err, second.err)
	}
	for _, status := range []string{"stopped", "error", "uninstalled"} {
		first.resource.Status = status
		first.resource.Config["retainedData"] = status == "uninstalled"
		if err := s.Update(&first.resource); err != nil {
			t.Fatal(err)
		}
		if _, err := create(second.resource.Name); !errors.As(err, &occupied) {
			t.Fatalf("reservation lost while %s: %v", status, err)
		}
	}
	if err := s.Delete(first.resource.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := create(second.resource.Name); err != nil {
		t.Fatalf("explicit record cleanup did not release the reservation: %v", err)
	}
}
