package main

import (
	"log"
	"os"
	"strings"
)

// These defaults preserve user overrides. madvdontneed=0 stops Go from clearing
// pages through an madvise that iSH does not implement, and asyncpreemptoff=1
// avoids signals iSH cannot deliver; two processors keep the flow parallel.
func runtimeEnvironmentForIsh(environment []string) ([]string, bool) {
	environment = append([]string(nil), environment...)
	changed := false

	get := func(name string) string {
		for _, entry := range environment {
			if value, ok := strings.CutPrefix(entry, name+"="); ok {
				return value
			}
		}
		return ""
	}

	set := func(name, value string) {
		for i, entry := range environment {
			if strings.HasPrefix(entry, name+"=") {
				environment[i] = name + "=" + value
				changed = true
				return
			}
		}
		environment = append(environment, name+"="+value)
		changed = true
	}

	if get("GOMAXPROCS") == "" {
		set("GOMAXPROCS", "2")
	}
	debug := get("GODEBUG")
	for _, setting := range []string{"madvdontneed=0", "asyncpreemptoff=1"} {
		name, _, _ := strings.Cut(setting, "=")
		present := false
		for _, option := range strings.Split(debug, ",") {
			key, _, _ := strings.Cut(option, "=")
			present = present || key == name
		}
		if !present {
			if debug != "" {
				debug += ","
			}
			debug += setting
		}
	}
	if debug != get("GODEBUG") {
		set("GODEBUG", debug)
	}
	return environment, changed
}

// holdIshBackground keeps iSH's location device open so the server survives the
// switch to Safari, where the sign-in page is opened. Coordinates are never read.
func holdIshBackground(locationPath string) func() {
	log.Print("iSH может запросить доступ к геолокации и локальной сети — разрешите оба запроса")
	file, err := os.Open(locationPath)
	if err != nil {
		log.Print("Фоновый режим iSH не включён, сервер всё равно работает")
		return func() {}
	}
	return func() {
		if err := file.Close(); err != nil {
			log.Print("Не удалось закрыть устройство геолокации iSH")
		}
	}
}
