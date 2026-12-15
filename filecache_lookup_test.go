package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// A repeat classification of the same program file is a cache lookup: the
// stamp read from the file's name finds the facts the first classification
// read through opened handles, and the file is not opened again. A file
// rewritten in place has another stamp and is opened and read again.
func TestARepeatClassificationDoesNotReopenTheProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "tool.exe")
	if err := os.WriteFile(program, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := pathStamp(program); !ok {
		t.Skip("this platform reads no stamp by name")
	}
	opens := 0
	counted := func(open func(string) (*os.File, error)) func(string) (*os.File, error) {
		return func(name string) (*os.File, error) {
			if name == program {
				opens++
			}
			return open(name)
		}
	}
	savedProgram, savedHeld := openProgram, openHeldProgram
	openProgram, openHeldProgram = counted(savedProgram), counted(savedHeld)
	t.Cleanup(func() { openProgram, openHeldProgram = savedProgram, savedHeld })

	first := ClassifyProgram(program, Code{})
	if opens == 0 {
		t.Fatal("the first classification read nothing through an opened handle")
	}
	opens = 0
	if again := ClassifyProgram(program, Code{}); again != first || ScriptHostProgram(program, Code{}) {
		t.Fatalf("the repeat classification reads %+v, the first %+v", again, first)
	}
	if opens != 0 {
		t.Fatalf("a repeat classification opened the program %d times", opens)
	}
	rewriteKeepingSizeAndTime(t, program, string(data))
	ClassifyProgram(program, Code{})
	if opens == 0 {
		t.Fatal("a file rewritten in place was not read again")
	}
}
