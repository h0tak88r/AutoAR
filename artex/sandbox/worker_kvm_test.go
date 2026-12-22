package sandbox

import "testing"

// The worker runs as uid 10001 and /dev/kvm is root:kvm 0660 on the host, so the
// device alone is not enough: the supplementary group is what lets open() succeed.
func TestWorkerKVMSpec(t *testing.T) {
	devices, groups := workerKVMSpec(108)
	if len(devices) != 1 {
		t.Fatalf("devices = %v", devices)
	}
	d := devices[0]
	if d["PathOnHost"] != "/dev/kvm" || d["PathInContainer"] != "/dev/kvm" || d["CgroupPermissions"] != "rw" {
		t.Fatalf("device = %v", d)
	}
	if len(groups) != 1 || groups[0] != "108" {
		t.Fatalf("groups = %v", groups)
	}
	if _, g := workerKVMSpec(0); len(g) != 0 {
		t.Fatalf("gid 0 must add no group, got %v", g)
	}
	if _, g := workerKVMSpec(-1); len(g) != 0 {
		t.Fatalf("negative gid must add no group, got %v", g)
	}
}
