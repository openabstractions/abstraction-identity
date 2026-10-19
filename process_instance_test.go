package identity

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestSameProcessInstanceRules runs the four rules of ID-M8 with fixed
// values, and rule 3 against this process's own fresh read.
func TestSameProcessInstanceRules(t *testing.T) {
	started := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name               string
		observed, expected Process
		ok                 bool
	}{
		{"1 other pid", Process{PID: 2, Generation: 7}, Process{PID: 1, Generation: 7}, false},
		{"1 other pid same start", Process{PID: 2, StartTime: started}, Process{PID: 1, StartTime: started}, false},
		{"2 same pidversion", Process{PID: 1, Generation: 7, StartTime: started.Add(time.Hour)}, Process{PID: 1, Generation: 7, StartTime: started}, true},
		{"2 other pidversion", Process{PID: 1, Generation: 8, StartTime: started}, Process{PID: 1, Generation: 7, StartTime: started}, false},
		{"4 same start", Process{PID: 1, StartTime: started}, Process{PID: 1, StartTime: started}, true},
		{"4 observed pidversion, same start", Process{PID: 1, Generation: 7, StartTime: started}, Process{PID: 1, StartTime: started}, true},
		{"4 other start", Process{PID: 1, StartTime: started.Add(time.Second)}, Process{PID: 1, StartTime: started}, false},
		{"4 XPC peer without start", Process{PID: 1}, Process{PID: 1, StartTime: started}, false},
		{"4 empty expectation", Process{PID: 1, StartTime: started}, Process{PID: 1}, false},
		{"recycled", Process{PID: 1, Generation: 7, Recycled: true}, Process{PID: 1, Generation: 7}, false},
	} {
		err := SameProcessInstance(test.observed, test.expected)
		if (err == nil) != test.ok {
			t.Errorf("%s: SameProcessInstance = %v, want ok=%v", test.name, err, test.ok)
		}
	}
	if err := SameProcessInstance(Process{PID: 1}, Process{PID: 1, StartTime: started}); err == nil || !strings.Contains(err.Error(), "lacks a pidversion") {
		t.Errorf("XPC peer against a start-time expectation: %v", err)
	}

	self, err := SelfProcess()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "darwin" {
		// Rule 3 has no fresh read here: an expected pidversion never matches
		// a peer that reports none.
		if self.Generation != 0 {
			t.Fatalf("SelfProcess on %s carries pidversion %d", runtime.GOOS, self.Generation)
		}
		if err := SameProcessInstance(Process{PID: self.PID}, Process{PID: self.PID, Generation: 7}); err == nil {
			t.Fatal("rule 3 matched on a platform without pidversions")
		}
		return
	}
	if self.Generation == 0 {
		t.Skip("this darwin build reads no pidversion")
	}
	if err := SameProcessInstance(Process{PID: self.PID}, self); err != nil {
		t.Fatalf("rule 3 against SelfProcess: %v", err)
	}
	higher := self
	higher.Generation++
	if err := SameProcessInstance(Process{PID: self.PID}, higher); err == nil {
		t.Fatal("rule 3 matched a pidversion one higher")
	}
}
