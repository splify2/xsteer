package appvpn

import "testing"

func TestВыборПроцесса(t *testing.T) {
	ps := map[uint32]Process{
		1: {1, 0, 10, `C:\Браузер\A.exe`},
		2: {2, 1, 20, `C:\B.exe`},
		3: {3, 2, 30, `C:\C.exe`},
		4: {4, 1, 5, `D:\a.exe`},
	}
	lookup := func(pid uint32) (Process, bool) { p, ok := ps[pid]; return p, ok }
	r := Rules{Only, []string{`c:\браузер\a.EXE`}, false}
	if r.Route(1, lookup) != Tunnel || r.Route(2, lookup) != Direct || r.Route(99, lookup) != Drop {
		t.Fatal("путь")
	}
	r.Children = true
	if r.Route(3, lookup) != Tunnel || r.Route(4, lookup) != Direct {
		t.Fatal("предки или повтор PID")
	}
	r.Mode = Except
	if r.Route(3, lookup) != Direct || r.Route(4, lookup) != Tunnel || r.Route(99, lookup) != Drop {
		t.Fatal("инверсия")
	}
	r.Apps = []string{"a.exe"}
	if r.Route(4, lookup) != Direct {
		t.Fatal("имя")
	}
}
func TestЛокальныеПути(t *testing.T) {
	for _, s := range []string{"", `\\server\app.exe`, `C:\..\a.exe`, `C:\a.exe:bad.exe`, `C:/a.exe`, `X:\\a.exe`, `*exe.exe`, `a.exe|b.exe`, `sub\a.exe`, "a\x00.exe"} {
		if ValidEXE(s, true) {
			t.Error(s)
		}
	}
	if !ValidEXE(`C:\a.exe`, false) || ValidEXE("a.exe", false) || !ValidEXE("a.exe", true) {
		t.Fatal("правила имён")
	}
}
