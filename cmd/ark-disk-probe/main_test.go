package main

import "testing"

func TestParseProbeConfigAndBuildHostScanner(t *testing.T) {
	t.Run("default mountinfo path with env node name", func(t *testing.T) {
		cfg, err := parseProbeConfig(nil, " ark-node-01 ")
		if err != nil {
			t.Fatalf("parseProbeConfig: %v", err)
		}
		scanner := buildHostScanner(cfg)
		if scanner.HostRoot != "/host" ||
			scanner.MountinfoPath != "/proc/self/mountinfo" ||
			scanner.NodeName != "ark-node-01" {
			t.Fatalf("unexpected default scanner: %+v", scanner)
		}
	})

	t.Run("explicit mountinfo path and node name flags", func(t *testing.T) {
		cfg, err := parseProbeConfig([]string{
			"--host-root= /host ",
			"--mountinfo-path= /host/mountinfo ",
			"--node-name= ark-lab-01 ",
		}, "ignored-env-node")
		if err != nil {
			t.Fatalf("parseProbeConfig: %v", err)
		}
		scanner := buildHostScanner(cfg)
		if scanner.HostRoot != "/host" ||
			scanner.MountinfoPath != "/host/mountinfo" ||
			scanner.NodeName != "ark-lab-01" {
			t.Fatalf("unexpected explicit scanner: %+v", scanner)
		}
	})

	t.Run("missing node name returns error", func(t *testing.T) {
		if _, err := parseProbeConfig(nil, "   "); err == nil {
			t.Fatal("expected error when node name is empty")
		}
	})

	t.Run("unknown flag returns error", func(t *testing.T) {
		if _, err := parseProbeConfig([]string{"--unknown-flag=1"}, "ark-node-01"); err == nil {
			t.Fatal("expected error on unknown flag")
		}
	})
}
