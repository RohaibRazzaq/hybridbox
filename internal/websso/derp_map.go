//go:build !windows

package websso

import (
	"encoding/json"
	"errors"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const derpMapPath = "/api/node-onboarding/derpmap.json"

// Build a minimal tailcfg.DERPMap from the verified primary release. Never
// serialize the raw region, arbitrary labels, addresses or key material.
func publicDERPMap(host string, raw json.RawMessage) ([]byte, error) {
	invalid := errors.New("public_derp_host requires a matching public TLS relay in the signed primary release")
	suffix, icann := publicsuffix.PublicSuffix(host)
	if validatePreviewBaseDomain(host) != nil || !icann || suffix == host || !strings.HasSuffix(host, "."+suffix) {
		return nil, invalid
	}
	var region struct {
		RegionID int
		Nodes    []struct {
			RegionID, DERPPort, STUNPort          int
			HostName, CertName                    string
			ForceHTTP, InsecureForTests, STUNOnly bool
		}
	}
	if json.Unmarshal(raw, &region) != nil || region.RegionID < 1 || region.RegionID > 65535 || len(region.Nodes) != 1 {
		return nil, invalid
	}
	n := region.Nodes[0]
	if n.HostName != host || n.RegionID != region.RegionID || n.ForceHTTP || n.InsecureForTests || n.STUNOnly || n.CertName != "" && n.CertName != host || n.DERPPort < 0 || n.DERPPort > 65535 || n.STUNPort < -1 || n.STUNPort > 65535 {
		return nil, invalid
	}
	node := map[string]any{"Name": "sbx-edge", "RegionID": region.RegionID, "HostName": host, "DERPPort": n.DERPPort, "STUNPort": n.STUNPort}
	output := map[string]any{"RegionID": region.RegionID, "RegionCode": "sbx-edge", "RegionName": "Hybridbox", "Nodes": []any{node}}
	return json.Marshal(map[string]any{"Regions": map[int]any{region.RegionID: output}})
}
