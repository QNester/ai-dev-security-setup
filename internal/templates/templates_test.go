package templates

import (
	"bytes"
	"strings"
	"testing"
	"text/template"
)

var templateFiles = []string{
	"linux/ai-dev-isolation.service",
	"linux/ai-dev-shared-alias.service",
	"linux/ai-dev-isolation.nft",
	"linux/nftables-dropin.conf",
	"linux/ai-dev-bwrap.apparmor4",
	"darwin/ai-sandbox.plist",
	"darwin/ai-sandbox.sb",
	"darwin/ai-review.sb",
	"vm/lima.yaml",
}

func TestTemplatesAreEmbedded(t *testing.T) {
	for _, name := range templateFiles {
		data, err := FS.ReadFile(name)
		if err != nil || len(data) == 0 {
			t.Fatalf("%s: len=%d err=%v", name, len(data), err)
		}
	}
}

func TestTemplatesRender(t *testing.T) {
	values := map[string]any{
		"NFTFile": "/etc/nftables/ai-dev-isolation.nft", "NFTPath": "/usr/sbin/nft", "AIUID": 999,
		"IPv4Exceptions": "", "IPv6Exceptions": "", "Tool": "claude",
		"Program": "/opt/ai-tools/bin/claude", "AIHome": "/home/ai-dev",
		"TmpRoot": "/var/lib/ai-sandbox/tmp", "SharedDir": "/home/alice/Developer",
		"RuntimeRoot": "/opt/ai-tools", "ReviewDir": "/private/var/review",
		"ReviewPath": "/private/var/review/input", "TmpRule": "", "NetworkRules": "",
		"Arch": "aarch64", "ImageURL": "https://example.invalid/ubuntu.img", "ImageDigest": "sha256:" + strings.Repeat("a", 64),
		"CPUs": 4, "Memory": "8GiB", "Disk": "60GiB",
		"MountPoint": "/home/sandbox-owner/Developer",
		"GuestOwner": "sandbox-owner", "GuestOwnerHome": "/home/sandbox-owner",
		"GuestOwnerUID": 50000,
		"BindfsPath":    "/usr/bin/bindfs", "UmountPath": "/usr/bin/umount",
		"AIUser": "ai-dev", "AIGID": 999, "IsolationUnit": "ai-dev-isolation.service",
		"SharedSource": "/srv/ai-dev-shared",
	}
	for _, name := range templateFiles {
		t.Run(name, func(t *testing.T) {
			data, err := FS.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			tmpl, err := template.New(name).Option("missingkey=error").Parse(string(data))
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			if err := tmpl.Execute(&output, values); err != nil {
				t.Fatal(err)
			}
			if output.Len() == 0 {
				t.Fatal("empty rendered template")
			}
		})
	}
}
