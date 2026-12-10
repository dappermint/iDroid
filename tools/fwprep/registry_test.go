// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"slices"
	"testing"
)

func TestBuildRegistryNetworkStackAndPlatformExpert(t *testing.T) {
	root := buildRegistry(&dtNode{props: []dtProp{{name: "name", value: []byte("device-tree\x00")}}})

	var find func(*regNode, string) *regNode
	find = func(n *regNode, name string) *regNode {
		if n.name == name {
			return n
		}
		for _, c := range n.children {
			if r := find(c, name); r != nil {
				return r
			}
		}
		return nil
	}

	platform := find(root, "D27AP")
	if platform == nil {
		t.Fatal("missing D27AP platform node")
	}
	if !slices.Contains(platform.chain, "IOPlatformExpertDevice") {
		t.Errorf("D27AP chain %v does not include IOPlatformExpertDevice", platform.chain)
	}

	netStack := find(root, "IONetworkStack")
	if netStack == nil {
		t.Fatal("missing IONetworkStack service node")
	}
	if netStack.class != "IONetworkStack" {
		t.Errorf("IONetworkStack class = %q, want IONetworkStack", netStack.class)
	}
	if netStack.planes&1 == 0 {
		t.Errorf("IONetworkStack planes = %d, want IOService plane (bit 0)", netStack.planes)
	}
}
