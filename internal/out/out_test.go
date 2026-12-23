package out

import "testing"

func TestCap(t *testing.T) {
	in := []string{"a", "b", "c", "d"}
	got := Cap(in, 2)
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "... and 2 more" {
		t.Fatalf("Cap(in, 2) = %v", got)
	}
	if len(in) != 4 || in[0] != "a" {
		t.Fatalf("Cap mutated its input: %v", in)
	}
	if got := Cap(in, 10); len(got) != 4 || got[3] != "d" {
		t.Fatalf("Cap(in, 10) = %v", got)
	}
	if got := Cap(in, 4); len(got) != 4 {
		t.Fatalf("Cap(in, 4) = %v", got)
	}
	if got := Cap(nil, 2); len(got) != 0 {
		t.Fatalf("Cap(nil, 2) = %v", got)
	}
}
