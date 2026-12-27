package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"io"
	"strings"
)

func directory(ctx context.Context, c *client.Client) ([]egress.NodeStatus, error) {
	var out egress.Directory
	err := c.Do(ctx, "GET", "/v1/egress/nodes", nil, &out, "")
	return out.Nodes, err
}
func (a *app) egressCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError("egress nodes | set NAME --creator ID | profile --stdin")
	}
	fs := a.flags("egress " + args[0])
	node := fs.String("creator", "", "creator daemon ID")
	stdin := fs.Bool("stdin", false, "read the proxy URL from a private pipe")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	switch args[0] {
	case "nodes":
		nodes, err := directory(ctx, c)
		if err != nil {
			return err
		}
		if a.json {
			return a.print(nodes)
		}
		for _, n := range nodes {
			fmt.Fprintln(a.out, n.NodeID, n.Name, n.OS+"/"+n.Arch, n.Status.Mode, n.Status.ProxyKind, n.Status.State)
		}
		return nil
	case "profile":
		if !*stdin || fs.NArg() != 0 {
			return usageError("egress profile --stdin")
		}
		raw, err := io.ReadAll(io.LimitReader(a.in, 4097))
		defer clear(raw)
		if err != nil || len(raw) > 4096 {
			return errors.New("invalid proxy input")
		}
		p, err := a.storeProfile(ctx, c, raw, "")
		if err != nil {
			return err
		}
		return a.print(p)
	case "set":
		if !protocol.ValidID(*node) || fs.NArg() != 1 {
			return usageError("egress set NAME --creator ID")
		}
		b, err := resolveSandbox(ctx, c, fs.Arg(0))
		if err != nil {
			return err
		}
		var out map[string]bool
		if err = c.Do(ctx, "POST", "/v1/egress/set", map[string]any{"sandbox_id": b.ID, "revision": b.Revision, "creator": *node}, &out, ""); err != nil {
			return err
		}
		return a.print(out)
	}
	return usageError("unknown egress command")
}
func (a *app) storeProfile(ctx context.Context, c *client.Client, raw []byte, idem string) (egress.Profile, error) {
	var out egress.Profile
	req := egress.ProfileRequest{URL: []byte(strings.TrimSpace(string(raw)))}
	defer clear(req.URL)
	u, err := egress.ManagedUpstream(req.URL, true)
	if err != nil {
		return out, err
	}
	defer u.Clear()
	if u.InsecureAuth() {
		fmt.Fprintln(a.errout, "Warning: this proxy sends credentials without TLS. Prefer HTTPS.")
	}
	err = c.Do(ctx, "POST", "/v1/egress/profiles", req, &out, idem)
	return out, err
}
func (a *app) choice(ctx context.Context, c *client.Client, mode, node, file, profile, idem string) (*protocol.NetworkPolicy, error) {
	p := &protocol.NetworkPolicy{EgressMode: protocol.EgressMode(mode)}
	if file != "" && mode != "clash" || profile != "" && mode != "relay" || node != "" && (mode == "host" || mode == "offline") {
		return nil, usageError("incompatible egress flags")
	}
	switch mode {
	case "offline":
		p.EgressMode = protocol.EgressModeDisabled
	case "host":
	case "creator", "relay", "clash":
		if mode == "clash" {
			p.EgressMode = protocol.EgressModeRelay
			if file == "" {
				return nil, usageError("clash requires --clash-file PATH (0600)")
			}
		}
		if node == "" || node == "auto" {
			nodes, err := directory(ctx, c)
			if err != nil {
				return nil, err
			}
			var ids []string
			for _, n := range nodes {
				if n.Status.Mode == p.EgressMode && n.Status.State == "connected" {
					ids = append(ids, n.NodeID)
				}
			}
			if len(ids) != 1 {
				return nil, fmt.Errorf("choose --egress-node ID from connected %s nodes %v", p.EgressMode, ids)
			}
			node = ids[0]
		}
		if mode == "clash" {
			raw, err := client.ReadPrivateFile(file, 4096)
			if err != nil {
				return nil, errors.New("cannot read private Clash file")
			}
			defer clear(raw)
			stored, err := a.storeProfile(ctx, c, raw, idem)
			if err != nil {
				return nil, err
			}
			profile = stored.ID
		}
		p.EgressNodeID = node
		p.ProxyPublicWeb = true
		p.EgressProfileID = profile
	default:
		return nil, usageError("choose --egress creator, clash, relay or offline")
	}
	return p, p.Validate()
}
