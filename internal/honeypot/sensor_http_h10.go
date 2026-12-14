package honeypot

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Koeder mit nachgebildeter API (H10, docs/PLAN-HONEYPOT64-H10.md): offene Docker-API (2375), Kubelet mit anonymem
// Zugriff (10250) und Elasticsearch mit Indizes (9200). Die Fallen antworten mit festen, erfundenen Metadaten und
// bestaetigen schreibende Aufrufe, ohne irgendetwas zu tun: kein Container, kein Befehl, kein Index, nichts wird
// gespeichert oder geladen. Zur echten Docker-Anbindung der Node (Healthchecks, PROXY64) gibt es keine Verbindung -
// alles hier sind Texte. Erfasst wird, was der Bot starten, ausfuehren, loeschen oder hinterlegen wollte.

// sensorAppCall liefert die Etiketten eines Aufrufs, der etwas veraendern oder ausfuehren will ("" = nur lesen oder
// anderes Profil). Ein Treffer zaehlt als http:exploit (sensor_http.go).
func sensorAppCall(persona string, r *http.Request, body []byte) string {
	switch persona {
	case PersonaDocker:
		return sensorDockerCall(r, body)
	case PersonaKubelet:
		return sensorKubeletCall(r, body)
	case PersonaElastic:
		return sensorElasticCall(r)
	}
	return ""
}

// sensorRandHex liefert n zufaellige Hex-Zeichen (Kennungen, die die API bei jedem Aufruf neu vergibt).
func sensorRandHex(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

// sensorTagClip: Wert fuer ein Etikett im Detail (eine Zeile, kein Komma, begrenzt).
func sensorTagClip(v string, n int) string {
	v = strings.Map(func(c rune) rune {
		switch {
		case c == ',':
			return ';'
		case c < 0x20 || c == 0x7f:
			return ' '
		}
		return c
	}, strings.TrimSpace(v))
	return storeClip(v, n)
}

// --- offene Docker-API (Profil "docker", Koeder "docker", Port 2375) ---

// sensorDockerVerRe: Versions-Praefix der API (/v1.43/containers/json).
var sensorDockerVerRe = regexp.MustCompile(`^/v1\.\d{1,2}(/|$)`)

// sensorDockerPath liefert den Pfad ohne Versions-Praefix, klein geschrieben.
func sensorDockerPath(r *http.Request) string {
	p := strings.ToLower(r.URL.Path)
	if m := sensorDockerVerRe.FindString(p); m != "" {
		p = "/" + strings.TrimPrefix(p, m)
	}
	return p
}

// sensorDockerOp ordnet einen Aufruf ein: op = Kurzname fuer das Etikett, write = veraendert oder fuehrt aus.
func sensorDockerOp(method, p string) (op string, write bool) {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	last := seg[len(seg)-1]
	switch {
	case method == http.MethodGet || method == http.MethodHead:
		return "", false
	case p == "/containers/create":
		return "create", true
	case p == "/images/create":
		return "pull", true
	case p == "/build":
		return "build", true
	case seg[0] == "containers" && len(seg) == 3 && method == http.MethodPost:
		switch last {
		case "start", "exec", "kill", "stop", "restart", "attach", "update", "rename", "pause", "unpause", "wait", "resize":
			return last, true
		}
	case seg[0] == "exec" && len(seg) == 3 && last == "start":
		return "exec-start", true
	case method == http.MethodDelete:
		return "delete", true
	case method == http.MethodPut && seg[0] == "containers" && last == "archive":
		return "upload", true
	}
	if method == http.MethodPost || method == http.MethodPut {
		return "write", true
	}
	return "", false
}

// sensorDockerCall: Etiketten eines schreibenden Aufrufs. Bei create und exec stehen Image, Befehl und die
// auffaelligen Schalter (privilegiert, Host-Verzeichnisse, Host-Netz) im Detail - daran erkennt man die Kampagne.
func sensorDockerCall(r *http.Request, body []byte) string {
	p := sensorDockerPath(r)
	op, write := sensorDockerOp(r.Method, p)
	if !write {
		return ""
	}
	tags := []string{"docker=" + op}
	switch op {
	case "pull":
		if img := r.URL.Query().Get("fromImage"); img != "" {
			if tag := r.URL.Query().Get("tag"); tag != "" && !strings.Contains(img, ":") {
				img += ":" + tag
			}
			tags = append(tags, "image="+sensorTagClip(img, 80))
		}
	case "create", "exec":
		var c struct {
			Image      string
			Cmd        any
			Entrypoint any
			HostConfig struct {
				Binds       []string
				Privileged  bool
				NetworkMode string
				PidMode     string
			}
		}
		if json.Unmarshal(body, &c) == nil {
			if c.Image != "" {
				tags = append(tags, "image="+sensorTagClip(c.Image, 80))
			}
			if c.HostConfig.Privileged {
				tags = append(tags, "privileged")
			}
			if c.HostConfig.NetworkMode == "host" {
				tags = append(tags, "hostnet")
			}
			if c.HostConfig.PidMode == "host" {
				tags = append(tags, "hostpid")
			}
			if len(c.HostConfig.Binds) > 0 {
				tags = append(tags, "bind="+sensorTagClip(c.HostConfig.Binds[0], 40))
			}
			cmd := sensorDockerWords(c.Entrypoint) + " " + sensorDockerWords(c.Cmd)
			if cmd = strings.TrimSpace(cmd); cmd != "" {
				tags = append(tags, "cmd="+sensorTagClip(cmd, 120))
			}
		}
	}
	return strings.Join(tags, ",")
}

// sensorDockerWords: Cmd bzw. Entrypoint der API (Text oder Liste von Texten) als eine Zeile.
func sensorDockerWords(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		w := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				w = append(w, s)
			}
		}
		return strings.Join(w, " ")
	}
	return ""
}

// dockerVersion: Engine-Version und API-Version je Sensor (stabil).
func (id *sensorIdent) dockerVersion() (engine, api, commit, goVer string) {
	switch id.choose("docker", "24", "25", "26", "27") {
	case "24":
		return "24.0.7", "1.43", "311b9ff", "go1.20.10"
	case "25":
		return "25.0.5", "1.44", "e63daec", "go1.21.8"
	case "26":
		return "26.1.4", "1.45", "de5c9cf", "go1.21.11"
	}
	return "27.3.1", "1.47", "41ca978", "go1.22.7"
}

// dockerOS: Betriebssystem und Kernel passend zur Distribution des Sensors.
func (id *sensorIdent) dockerOS() (name, kernel string) {
	if id.ubuntu() {
		return "Ubuntu 24.04." + id.choose("docker-os", "1", "2", "3") + " LTS", "6.8.0-" + id.choose("docker-kernel", "45", "51", "60", "71") + "-generic"
	}
	return "Debian GNU/Linux 12 (bookworm)", "6.1.0-" + id.choose("docker-kernel", "21", "25", "28", "31") + "-amd64"
}

// sensorDocker antwortet wie eine Docker-API ohne TLS und ohne Anmeldung: Lese-Aufrufe mit einem kleinen, festen
// Bestand, schreibende Aufrufe wie bei Erfolg. Es gibt keinen Container und kein Image.
func sensorDocker(w http.ResponseWriter, r *http.Request, id *sensorIdent) {
	const ct = "application/json"
	eng, api, commit, goVer := id.dockerVersion()
	osName, kernel := id.dockerOS()
	h := w.Header()
	h.Set("Api-Version", api)
	h.Set("Docker-Experimental", "false")
	h.Set("Ostype", "linux")
	h.Set("Server", "Docker/"+eng+" (linux)")
	p := sensorDockerPath(r)
	op, write := sensorDockerOp(r.Method, p)
	cid := id.hex("docker-c1", 64)
	switch {
	case p == "/_ping":
		h.Set("Builder-Version", "2")
		h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=utf-8", "OK")
	case p == "/version" && !write:
		sensorHTTPWrite(w, http.StatusOK, ct, `{"Platform":{"Name":"Docker Engine - Community"},"Version":"`+eng+`","ApiVersion":"`+api+
			`","MinAPIVersion":"1.24","GitCommit":"`+commit+`","GoVersion":"`+goVer+`","Os":"linux","Arch":"amd64","KernelVersion":"`+kernel+
			`","BuildTime":"`+sensorDockerBuilt(eng)+`"}`+"\n")
	case p == "/info" && !write:
		sensorHTTPWrite(w, http.StatusOK, ct, `{"ID":"`+id.hex("docker-id", 8)+"-"+id.hex("docker-id2", 4)+"-"+id.hex("docker-id3", 4)+"-"+id.hex("docker-id4", 4)+"-"+id.hex("docker-id5", 12)+
			`","Containers":3,"ContainersRunning":3,"ContainersPaused":0,"ContainersStopped":0,"Images":5,"Driver":"overlay2",`+
			`"MemoryLimit":true,"SwapLimit":true,"CpuCfsPeriod":true,"CpuCfsQuota":true,"IPv4Forwarding":true,"Debug":false,"NFd":52,"NGoroutines":88,`+
			`"LoggingDriver":"json-file","CgroupDriver":"systemd","CgroupVersion":"2","KernelVersion":"`+kernel+`","OperatingSystem":"`+osName+
			`","OSType":"linux","Architecture":"x86_64","IndexServerAddress":"https://index.docker.io/v1/","NCPU":4,"MemTotal":8242393088,`+
			`"DockerRootDir":"/var/lib/docker","HttpProxy":"","HttpsProxy":"","NoProxy":"","Name":"`+id.host+`","Labels":[],"ExperimentalBuild":false,`+
			`"ServerVersion":"`+eng+`","Runtimes":{"io.containerd.runc.v2":{"path":"runc"},"runc":{"path":"runc"}},"DefaultRuntime":"runc",`+
			`"Swarm":{"NodeID":"","NodeAddr":"","LocalNodeState":"inactive","ControlAvailable":false,"Error":"","RemoteManagers":null},`+
			`"LiveRestoreEnabled":false,"Isolation":"","InitBinary":"docker-init","SecurityOptions":["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"],`+
			`"Warnings":["WARNING: API is accessible on http://0.0.0.0:2375 without encryption.\n         Access to the remote API is equivalent to root access on the host. Refer\n`+
			`         to the 'Docker daemon attack surface' section in the documentation for\n         more information: https://docs.docker.com/go/attack-surface/"]}`+"\n")
	case p == "/containers/json" && !write:
		created := strconv.FormatInt(time.Now().Add(-23*24*time.Hour).Unix(), 10)
		sensorHTTPWrite(w, http.StatusOK, ct, `[{"Id":"`+cid+`","Names":["/web"],"Image":"nginx:1.27","ImageID":"sha256:`+id.hex("docker-i1", 64)+
			`","Command":"/docker-entrypoint.sh nginx -g 'daemon off;'","Created":`+created+`,"Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"}],`+
			`"Labels":{},"State":"running","Status":"Up 3 weeks","HostConfig":{"NetworkMode":"bridge"},"Mounts":[]},`+
			`{"Id":"`+id.hex("docker-c2", 64)+`","Names":["/db"],"Image":"postgres:16","ImageID":"sha256:`+id.hex("docker-i2", 64)+
			`","Command":"docker-entrypoint.sh postgres","Created":`+created+`,"Ports":[{"PrivatePort":5432,"Type":"tcp"}],`+
			`"Labels":{},"State":"running","Status":"Up 3 weeks","HostConfig":{"NetworkMode":"bridge"},"Mounts":[]},`+
			`{"Id":"`+id.hex("docker-c3", 64)+`","Names":["/cache"],"Image":"redis:7","ImageID":"sha256:`+id.hex("docker-i3", 64)+
			`","Command":"docker-entrypoint.sh redis-server","Created":`+created+`,"Ports":[{"PrivatePort":6379,"Type":"tcp"}],`+
			`"Labels":{},"State":"running","Status":"Up 3 weeks","HostConfig":{"NetworkMode":"bridge"},"Mounts":[]}]`+"\n")
	case p == "/images/json" && !write:
		sensorHTTPWrite(w, http.StatusOK, ct, `[{"Containers":-1,"Created":1727740800,"Id":"sha256:`+id.hex("docker-i1", 64)+
			`","Labels":null,"ParentId":"","RepoDigests":[],"RepoTags":["nginx:1.27"],"SharedSize":-1,"Size":187694648},`+
			`{"Containers":-1,"Created":1727136000,"Id":"sha256:`+id.hex("docker-i2", 64)+`","Labels":null,"ParentId":"","RepoDigests":[],"RepoTags":["postgres:16"],"SharedSize":-1,"Size":431580442},`+
			`{"Containers":-1,"Created":1726531200,"Id":"sha256:`+id.hex("docker-i3", 64)+`","Labels":null,"ParentId":"","RepoDigests":[],"RepoTags":["redis:7"],"SharedSize":-1,"Size":117242113}]`+"\n")
	case p == "/networks" && !write:
		sensorHTTPWrite(w, http.StatusOK, ct, `[{"Name":"bridge","Id":"`+id.hex("docker-n1", 64)+`","Scope":"local","Driver":"bridge","EnableIPv6":false,`+
			`"IPAM":{"Driver":"default","Options":null,"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]},"Internal":false,"Attachable":false,"Ingress":false,"Options":{},"Labels":{}},`+
			`{"Name":"host","Id":"`+id.hex("docker-n2", 64)+`","Scope":"local","Driver":"host","EnableIPv6":false,"IPAM":{"Driver":"default","Options":null,"Config":[]},"Internal":false,"Attachable":false,"Ingress":false,"Options":{},"Labels":{}}]`+"\n")
	case p == "/volumes" && !write:
		sensorHTTPWrite(w, http.StatusOK, ct, `{"Volumes":[{"CreatedAt":"2026-03-02T08:14:11Z","Driver":"local","Labels":null,"Mountpoint":"/var/lib/docker/volumes/pgdata/_data","Name":"pgdata","Options":null,"Scope":"local"}],"Warnings":null}`+"\n")
	case op == "create" || op == "exec":
		// der Bot bekommt eine Kennung und schickt darauf start bzw. exec-start - beides wird nur erfasst
		sensorHTTPWrite(w, http.StatusCreated, ct, `{"Id":"`+sensorRandHex(64)+`","Warnings":[]}`+"\n")
	case op == "pull":
		img := sensorTagClip(r.URL.Query().Get("fromImage"), 80)
		b, _ := json.Marshal("Pulling from " + img)
		sensorHTTPWrite(w, http.StatusOK, ct, `{"status":`+string(b)+`,"id":"latest"}`+"\r\n"+`{"status":"Digest: sha256:`+sensorRandHex(64)+`"}`+"\r\n"+
			`{"status":"Status: Image is up to date"}`+"\r\n")
	case op == "wait":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"StatusCode":0}`+"\n")
	case op == "exec-start" || op == "attach" || op == "build":
		sensorHTTPWrite(w, http.StatusOK, "application/vnd.docker.raw-stream", "")
	case write:
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		sensorHTTPWrite(w, http.StatusOK, ct, `{"Id":"`+cid+`","Created":"2026-03-02T08:14:12.118402031Z","Path":"/docker-entrypoint.sh","Args":["nginx","-g","daemon off;"],`+
			`"State":{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":1432,"ExitCode":0,"Error":""},`+
			`"Image":"sha256:`+id.hex("docker-i1", 64)+`","Name":"/web","RestartCount":0,"Driver":"overlay2","Platform":"linux","HostConfig":{"NetworkMode":"bridge","Privileged":false},`+
			`"Config":{"Hostname":"`+cid[:12]+`","Image":"nginx:1.27","Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]}}`+"\n")
	case strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/json"):
		sensorHTTPWrite(w, http.StatusOK, ct, `{"ID":"`+sensorRandHex(64)+`","Running":false,"ExitCode":0,"ProcessConfig":{"tty":false,"entrypoint":"sh","arguments":[]},"OpenStdin":false,"OpenStderr":true,"OpenStdout":true,"ContainerID":"`+cid+`","Pid":0}`+"\n")
	case strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/logs"):
		sensorHTTPWrite(w, http.StatusOK, "application/vnd.docker.raw-stream", "")
	default:
		sensorHTTPWrite(w, http.StatusNotFound, ct, `{"message":"page not found"}`+"\n")
	}
}

// sensorDockerBuilt: Build-Datum je Engine-Version (fest).
func sensorDockerBuilt(eng string) string {
	switch eng {
	case "24.0.7":
		return "2023-10-26T09:08:02.000000000+00:00"
	case "25.0.5":
		return "2024-03-19T15:05:10.000000000+00:00"
	case "26.1.4":
		return "2024-06-05T11:28:57.000000000+00:00"
	}
	return "2024-09-20T11:41:00.000000000+00:00"
}

// --- Kubelet mit anonymem Zugriff (Profil "kubelet", Koeder "kubelet", Port 10250) ---

// sensorKubeletCall: Etiketten fuer Aufrufe, die im Pod etwas ausfuehren wollen (/run, /exec, /attach, /portForward,
// /cri/exec). Der Befehl steht im Detail.
func sensorKubeletCall(r *http.Request, body []byte) string {
	p := strings.ToLower(r.URL.Path)
	op := ""
	for _, x := range []string{"run", "exec", "attach", "portforward"} {
		if strings.HasPrefix(p, "/"+x+"/") || strings.HasPrefix(p, "/cri/"+x+"/") {
			op = x
			break
		}
	}
	if op == "" {
		return ""
	}
	tags := []string{"kubelet=" + op}
	if seg := strings.Split(strings.Trim(r.URL.Path, "/"), "/"); len(seg) >= 3 {
		tags = append(tags, "pod="+sensorTagClip(strings.Join(seg[1:min(len(seg), 4)], "/"), 80))
	}
	cmd := strings.Join(r.URL.Query()["command"], " ")
	if c := r.URL.Query().Get("cmd"); c != "" {
		cmd = c
	}
	if cmd == "" && len(body) > 0 && len(body) < 4096 { // /run schickt cmd=... als Formular
		if q, err := url.ParseQuery(string(body)); err == nil {
			cmd = q.Get("cmd")
		}
	}
	if cmd != "" {
		tags = append(tags, "cmd="+sensorTagClip(cmd, 120))
	}
	return strings.Join(tags, ",")
}

// sensorKubelet antwortet wie ein Kubelet, das anonyme Anfragen zulaesst: /pods und /runningpods mit zwei erfundenen
// Pods, /healthz, /metrics; Ausfuehren (/run, /exec) liefert eine leere Ausgabe. Kein Pod, kein Befehl.
func sensorKubelet(w http.ResponseWriter, r *http.Request, id *sensorIdent) {
	const ct = "application/json"
	p := strings.ToLower(r.URL.Path)
	uid1, uid2 := id.hex("kube-u1", 32), id.hex("kube-u2", 32)
	uid := func(h string) string { return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32] }
	suffix := id.hex("kube-pod", 5)
	pods := `{"metadata":{"name":"kube-proxy-` + suffix + `","namespace":"kube-system","uid":"` + uid(uid1) + `","creationTimestamp":"2026-03-02T08:14:11Z","labels":{"k8s-app":"kube-proxy"}},` +
		`"spec":{"containers":[{"name":"kube-proxy","image":"registry.k8s.io/kube-proxy:v1.30.6","command":["/usr/local/bin/kube-proxy","--config=/var/lib/kube-proxy/config.conf"]}],"nodeName":"` + id.host + `","hostNetwork":true},` +
		`"status":{"phase":"Running","hostIP":"10.0.0.11","podIP":"10.0.0.11","startTime":"2026-03-02T08:14:12Z"}},` +
		`{"metadata":{"name":"web-7d4b9c6f5-` + suffix + `","namespace":"default","uid":"` + uid(uid2) + `","creationTimestamp":"2026-03-02T08:20:41Z","labels":{"app":"web"}},` +
		`"spec":{"containers":[{"name":"web","image":"nginx:1.27","ports":[{"containerPort":80,"protocol":"TCP"}]}],"nodeName":"` + id.host + `"},` +
		`"status":{"phase":"Running","hostIP":"10.0.0.11","podIP":"10.244.0.14","startTime":"2026-03-02T08:20:43Z"}}`
	switch {
	case sensorKubeletCall(r, nil) != "":
		sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=utf-8", "") // Ausgabe des „Befehls“: leer
	case p == "/healthz":
		sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=utf-8", "ok")
	case p == "/pods" || p == "/pods/":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[`+pods+`]}`+"\n")
	case p == "/runningpods" || p == "/runningpods/":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[`+
			`{"metadata":{"name":"kube-proxy-`+suffix+`","namespace":"kube-system","uid":"`+uid(uid1)+`"},"spec":{"containers":[{"name":"kube-proxy","image":"sha256:`+id.hex("kube-i1", 64)+`"}]},"status":{}},`+
			`{"metadata":{"name":"web-7d4b9c6f5-`+suffix+`","namespace":"default","uid":"`+uid(uid2)+`"},"spec":{"containers":[{"name":"web","image":"sha256:`+id.hex("kube-i2", 64)+`"}]},"status":{}}]}`+"\n")
	case p == "/metrics" || strings.HasPrefix(p, "/metrics/"):
		sensorHTTPWrite(w, http.StatusOK, "text/plain; version=0.0.4; charset=utf-8",
			"# HELP kubelet_running_pods [ALPHA] Number of pods that have a running pod sandbox\n# TYPE kubelet_running_pods gauge\nkubelet_running_pods 2\n"+
				"# HELP kubernetes_build_info [ALPHA] A metric with a constant '1' value labeled by major, minor, git version, git commit, git tree state, build date, Go version, and compiler from which Kubernetes was built, and platform on which it is running.\n"+
				"# TYPE kubernetes_build_info gauge\nkubernetes_build_info{build_date=\"2024-10-22T20:28:14Z\",compiler=\"gc\",git_commit=\""+sensorStableHex("kube-1.30.6", 40)+
				"\",git_tree_state=\"clean\",git_version=\"v1.30.6\",go_version=\"go1.22.8\",major=\"1\",minor=\"30\",platform=\"linux/amd64\"} 1\n")
	case p == "/stats/summary":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"node":{"nodeName":"`+id.host+`","startTime":"2026-03-02T08:13:40Z"},"pods":[]}`+"\n")
	case strings.HasPrefix(p, "/containerlogs/") || strings.HasPrefix(p, "/logs/"):
		sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=utf-8", "")
	default:
		sensorHTTPWrite(w, http.StatusNotFound, "text/plain; charset=utf-8", "404 page not found\n")
	}
}

// --- Elasticsearch: Indizes und schreibende Aufrufe (Profil "elasticsearch", sensor_http_persona.go) ---

// sensorElasticIndices: erfundene Indizes eines offenen Knotens (Name, Dokumente, Groesse).
var sensorElasticIndices = []struct{ name, docs, size string }{
	{"customers", "18422", "9.1mb"}, {"orders-2026.11", "70311", "41.6mb"}, {"logs-app", "241906", "118.2mb"},
}

// esUUID: Kennung im Format von Elasticsearch (22 Zeichen base64url), stabil je Sensor.
func (id *sensorIdent) esUUID(salt string) string {
	u := id.sum(salt)
	return base64.RawURLEncoding.EncodeToString(u[:16])
}

// sensorElasticCall: Etiketten fuer Aufrufe, die Daten loeschen, schreiben oder Einstellungen aendern - so arbeiten
// die Bots, die offene Knoten leeren und eine Notiz hinterlassen (die Notiz steht als Payload im Ereignis).
func sensorElasticCall(r *http.Request) string {
	p := strings.ToLower(r.URL.Path)
	idx, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	switch {
	case r.Method == http.MethodDelete:
		return "es=delete,index=" + sensorTagClip(idx, 60)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		return ""
	case strings.HasPrefix(idx, "_snapshot"):
		return "es=snapshot"
	case idx == "_cluster" && strings.HasPrefix(rest, "settings"):
		return "es=settings"
	case idx == "_bulk" || rest == "_bulk":
		return "es=bulk"
	case strings.HasSuffix(p, "/_search") || idx == "_search" || strings.Contains(p, "/_msearch") || strings.Contains(p, "/_count") ||
		idx == "_sql":
		return "" // Abfragen per POST
	case strings.HasPrefix(idx, "_"):
		return "es=write,api=" + sensorTagClip(idx, 40)
	case rest == "" && r.Method == http.MethodPut:
		return "es=create,index=" + sensorTagClip(idx, 60)
	case strings.HasPrefix(rest, "_doc") || strings.HasPrefix(rest, "_create") || strings.HasPrefix(rest, "_update") || rest == "" ||
		strings.HasPrefix(rest, "_delete_by_query") || strings.HasPrefix(rest, "_mapping") || strings.HasPrefix(rest, "_settings"):
		op, _, _ := strings.Cut(strings.TrimPrefix(rest, "_"), "/")
		if op == "" {
			op = "doc"
		}
		return "es=" + sensorTagClip(op, 20) + ",index=" + sensorTagClip(idx, 60)
	}
	return ""
}

// sensorElasticMore beantwortet die Aufrufe rund um die erfundenen Indizes (true = beantwortet). Suchen liefern
// keine Treffer; schreibende Aufrufe werden bestaetigt, ohne etwas zu speichern.
func sensorElasticMore(w http.ResponseWriter, r *http.Request, id *sensorIdent, call string) bool {
	const ct = "application/json; charset=UTF-8"
	p := strings.ToLower(r.URL.Path)
	idx, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	known := false
	for _, x := range sensorElasticIndices {
		known = known || x.name == idx
	}
	js := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	switch {
	case p == "/_cat/indices" || strings.HasPrefix(p, "/_cat/indices/"):
		if strings.Contains(r.URL.Query().Get("format"), "json") {
			var rows []string
			for _, x := range sensorElasticIndices {
				rows = append(rows, `{"health":"yellow","status":"open","index":"`+x.name+`","uuid":"`+id.esUUID("es-idx-"+x.name)+`","pri":"1","rep":"1","docs.count":"`+x.docs+
					`","docs.deleted":"0","store.size":"`+x.size+`","pri.store.size":"`+x.size+`"}`)
			}
			sensorHTTPWrite(w, http.StatusOK, ct, "["+strings.Join(rows, ",")+"]")
			return true
		}
		out := ""
		for _, x := range sensorElasticIndices {
			out += "yellow open " + x.name + " " + id.esUUID("es-idx-"+x.name) + " 1 1 " + x.docs + " 0 " + x.size + " " + x.size + "\n"
		}
		sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=UTF-8", out)
	case p == "/_aliases" || p == "/_alias" || p == "/_mapping" || p == "/_all" || p == "/_all/_mapping" || p == "/_all/_settings" || p == "/_settings":
		if call != "" {
			sensorHTTPWrite(w, http.StatusOK, ct, `{"acknowledged":true}`)
			return true
		}
		var rows []string
		for _, x := range sensorElasticIndices {
			rows = append(rows, `"`+x.name+`":{"aliases":{}}`)
		}
		sensorHTTPWrite(w, http.StatusOK, ct, "{"+strings.Join(rows, ",")+"}")
	case p == "/_nodes" || strings.HasPrefix(p, "/_nodes/") || p == "/_cat/nodes":
		if p == "/_cat/nodes" {
			sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=UTF-8", "10.0.0.11 41 96 3 0.12 0.10 0.09 cdfhilmrstw * "+id.host+"\n")
			return true
		}
		sensorHTTPWrite(w, http.StatusOK, ct, `{"_nodes":{"total":1,"successful":1,"failed":0},"cluster_name":"elasticsearch","nodes":{"`+id.esUUID("es-node")+
			`":{"name":"`+id.host+`","transport_address":"10.0.0.11:9300","host":"10.0.0.11","ip":"10.0.0.11","roles":["data","ingest","master"]}}}`)
	case idx == "_search" || strings.HasSuffix(p, "/_search") && (known || idx == "_all" || idx == "*"):
		sensorHTTPWrite(w, http.StatusOK, ct, `{"took":2,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},`+
			`"hits":{"total":{"value":0,"relation":"eq"},"max_score":null,"hits":[]}}`)
	case strings.Contains(p, "/_count") && (known || idx == "_count" || idx == "_all"):
		sensorHTTPWrite(w, http.StatusOK, ct, `{"count":0,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0}}`)
	case call == "es=bulk":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"took":3,"errors":false,"items":[]}`)
	case call == "es=snapshot" || call == "es=settings" || strings.HasPrefix(call, "es=write"):
		sensorHTTPWrite(w, http.StatusOK, ct, `{"acknowledged":true}`)
	case strings.HasPrefix(call, "es=delete"):
		if idx != "_all" && idx != "*" && !known && !strings.Contains(idx, ",") {
			return false // unbekannter Index: wie bisher index_not_found
		}
		sensorHTTPWrite(w, http.StatusOK, ct, `{"acknowledged":true}`)
	case strings.HasPrefix(call, "es=create"):
		sensorHTTPWrite(w, http.StatusOK, ct, `{"acknowledged":true,"shards_acknowledged":true,"index":`+js(idx)+`}`)
	case strings.HasPrefix(call, "es=") && !strings.HasPrefix(idx, "_"):
		docID, _ := strings.CutPrefix(rest, "_doc/")
		if docID == rest || docID == "" {
			docID = sensorRandHex(20)
		}
		sensorHTTPWrite(w, http.StatusCreated, ct, `{"_index":`+js(idx)+`,"_type":"_doc","_id":`+js(storeClip(docID, 64))+`,"_version":1,"result":"created",`+
			`"_shards":{"total":2,"successful":1,"failed":0},"_seq_no":0,"_primary_term":1}`)
	case known && rest == "":
		sensorHTTPWrite(w, http.StatusOK, ct, `{`+js(idx)+`:{"aliases":{},"mappings":{},"settings":{"index":{"number_of_shards":"1","number_of_replicas":"1","uuid":"`+
			id.esUUID("es-idx-"+idx)+`","provided_name":`+js(idx)+`}}}}`)
	default:
		return false
	}
	return true
}
