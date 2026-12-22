package appcover

import "testing"

func TestClassifyCoversAllTiers(t *testing.T) {
	cases := []struct {
		name string
		want Category
	}{
		{"svchost(DoSvc)", CatSystemBG},
		{"CHROME.EXE", CatBrowser},
		{"firefox.exe", CatBrowser},
		{"OneDrive.exe", CatCloudSync},
		{"Discord.exe", CatDesktopApp},
		{"steam.exe", CatGame},
		{"customapp.exe", CatOther},
		{"unattributed", CatOther},
	}
	for _, tc := range cases {
		got := Classify(tc.name)
		if got.Category != tc.want {
			t.Fatalf("Classify(%q) = %s, want %s", tc.name, got.Category, tc.want)
		}
		if got.Layers == "" {
			t.Fatalf("Classify(%q) returned empty layers description", tc.name)
		}
	}
}
