package buildinfo

import "testing"

func TestSameArtifact(t *testing.T) {
	a := Info{Version: "v1", Revision: "abc"}
	if !a.SameArtifact(Info{Version: "v1", Revision: "abc"}) {
		t.Fatal("identical identities did not match")
	}
	if a.SameArtifact(Info{Version: "v2", Revision: "abc"}) {
		t.Fatal("different versions matched")
	}
	if a.SameArtifact(Info{Version: "v1", Revision: "def"}) {
		t.Fatal("different revisions matched")
	}
	if !(Info{Version: "devel"}).SameArtifact(Info{Version: "devel"}) {
		t.Fatal("revision-less identical identities did not match")
	}
}
