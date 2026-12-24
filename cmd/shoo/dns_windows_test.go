package main

import (
	"errors"
	"testing"

	"shoo/internal/winnet"
)

// disableDNS deletes the DNS server only when this returns no error.
func TestRestorePresentReportsFailure(t *testing.T) {
	oldSet, oldStatic := setAdapterDNS, staticDNS
	t.Cleanup(func() { setAdapterDNS, staticDNS = oldSet, oldStatic })
	staticDNS = func(_ string, v6 bool) []string { return shooDNS(v6) }
	adapters := []winnet.Adapter{{Name: "Wi-Fi", GUID: "{A}"}, {Name: "LAN", GUID: "{B}"}}
	before := map[string][]string{"{B}": {"9.9.9.9"}}
	got := map[string][]string{}
	setAdapterDNS = func(a winnet.Adapter, v6 bool, servers []string) error {
		if a.Name == "Wi-Fi" {
			return errors.New("refused")
		}
		got[beforeKey(a.GUID, v6)] = servers
		return nil
	}
	if restorePresent(adapters, before) == nil {
		t.Error("no error")
	}
	if len(got["{B}"]) != 1 || got["{B}"][0] != "9.9.9.9" {
		t.Errorf("the other adapter wasn't restored: %v", got)
	}
	setAdapterDNS = func(winnet.Adapter, bool, []string) error { return nil }
	if err := restorePresent(adapters, before); err != nil {
		t.Error(err)
	}
}
