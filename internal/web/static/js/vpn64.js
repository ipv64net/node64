// VPN64: Linien zwischen den Karten der Uebersicht, Zustand nachladen, Dialoge der Seite VPN-Server.
// Die Seiten kommen fertig vom Server; ohne dieses Skript fehlen nur Linien und das Nachladen.
(function () {
	"use strict";
	var NS = "http://www.w3.org/2000/svg";

	// ---- Linien: von der rechten Kante der einen Karte zur linken der anderen, in der Mitte ein Punkt mit dem Zustand
	function draw() {
		var topo = document.getElementById("vpn64-topo");
		if (!topo) { return; }
		var svg = topo.querySelector("svg");
		topo.querySelectorAll(".vpn-bub").forEach(function (b) { b.remove(); });
		while (svg.firstChild) { svg.removeChild(svg.firstChild); }
		if (window.getComputedStyle(svg).display === "none") { return; } // schmale Anzeige: Karten untereinander, ohne Linien
		var links = [];
		try { links = JSON.parse(topo.getAttribute("data-links") || "[]"); } catch (err) { links = []; }
		var r0 = topo.getBoundingClientRect();
		links.forEach(function (l) {
			var a = document.getElementById(l.a), b = document.getElementById(l.b);
			if (!a || !b) { return; }
			var ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
			var x1 = ra.right - r0.left, y1 = ra.top + ra.height / 2 - r0.top;
			var x2 = rb.left - r0.left, y2 = rb.top + rb.height / 2 - r0.top, dx = (x2 - x1) / 2;
			if (x2 <= x1) { return; }
			var p = document.createElementNS(NS, "path");
			p.setAttribute("class", "vpn-ln" + (l.st === "on" ? " on" : ""));
			p.setAttribute("d", "M" + x1 + " " + y1 + " C" + (x1 + dx) + " " + y1 + "," + (x2 - dx) + " " + y2 + "," + x2 + " " + y2);
			svg.appendChild(p);
			var bub = document.createElement("span"), dot = document.createElement("span");
			bub.className = "vpn-bub";
			bub.style.left = (x1 + x2) / 2 + "px";
			bub.style.top = (y1 + y2) / 2 + "px";
			dot.className = "vpn-dot " + (l.st === "on" || l.st === "idle" || l.st === "err" ? l.st : "off");
			bub.appendChild(dot);
			topo.appendChild(bub);
		});
	}
	draw();
	window.addEventListener("resize", draw);
	if (window.ResizeObserver && document.getElementById("vpn64-topo")) {
		new ResizeObserver(draw).observe(document.getElementById("vpn64-topo"));
	}
	if (document.fonts && document.fonts.ready) { document.fonts.ready.then(draw); }

	// ---- Zustand nachladen: dieselbe Seite holen und nur die Teile mit data-live austauschen
	var liveRoot = document.querySelector("[data-vpn64-live]");
	var EVERY = 5000, EVERY_BUSY = 2000; // solange ein Auftrag am Cloud Router laeuft, oefter nachsehen
	// editing: jemand tippt gerade oder hat ein Formular aufgeklappt - dann die Seite nicht neu laden
	function editing() {
		var a = document.activeElement;
		return !!(a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) || !!document.querySelector(".collapse.show form, details[open] input");
	}
	function busy() {
		// ein offener Dialog haelt das Nachladen an - ausser der Cloud-Verbindung, deren Zustand weiterlaufen soll
		if (document.hidden || document.querySelector(".modal.show:not([data-vpn64-live-ok])")) { return true; }
		var a = document.activeElement;
		return !!(a && a.closest && a.closest("[data-live]") && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName));
	}
	function refresh() {
		if (busy()) { return; }
		fetch(liveRoot.getAttribute("data-vpn64-live"), { credentials: "same-origin", cache: "no-store" }).then(function (r) {
			return r.ok && !r.redirected ? r.text() : Promise.reject(r.status);
		}).then(function (html) {
			if (busy()) { return; }
			var doc = new DOMParser().parseFromString(html, "text/html");
			// Aufbau geaendert (neuer Cloud Router, Gateway weg, Peer fertig): ganze Seite neu laden
			var shape = doc.querySelector("[data-vpn64-shape]");
			if (shape && liveRoot.hasAttribute("data-vpn64-shape") && shape.getAttribute("data-vpn64-shape") !== liveRoot.getAttribute("data-vpn64-shape")) {
				if (!editing()) { location.reload(); }
				return;
			}
			var redraw = false;
			document.querySelectorAll("[data-live][id]").forEach(function (el) {
				var neu = doc.getElementById(el.id);
				if (!neu) { return; }
				var cur = el;
				if (el.id === "vpn64-topo") { // Linien und Punkte zeichnet draw(): nur die Karten vergleichen
					cur = el.cloneNode(true);
					cur.querySelectorAll(".vpn-bub").forEach(function (b) { b.remove(); });
					var svg = cur.querySelector("svg");
					while (svg && svg.firstChild) { svg.removeChild(svg.firstChild); }
					if (el.getAttribute("data-links") !== neu.getAttribute("data-links")) {
						el.setAttribute("data-links", neu.getAttribute("data-links") || "[]");
						redraw = true;
					}
				}
				if (cur.innerHTML !== neu.innerHTML) {
					el.innerHTML = neu.innerHTML;
					redraw = redraw || el.id === "vpn64-topo";
				}
			});
			if (redraw) { draw(); } // sonst bleiben die Punkte stehen und pulsieren ruhig weiter
		}).catch(function () { /* naechster Versuch beim naechsten Takt */ });
	}
	function tick() {
		refresh();
		var busyJob = document.querySelector('[data-job-state="queued"], [data-job-state="running"], [data-vpn64-busy], .vpn-dot.wait');
		setTimeout(tick, busyJob ? EVERY_BUSY : EVERY);
	}
	if (liveRoot && window.fetch && window.DOMParser) { setTimeout(tick, EVERY_BUSY); }

	// ---- Auswahl "Darf erreichen": Erklaerung der gewaehlten Stufe darunter
	function accessHint(sel) {
		var box = document.querySelector('[data-vpn64-access-hint="' + sel.id + '"]');
		var opt = sel.options[sel.selectedIndex];
		if (box && opt) { box.textContent = opt.getAttribute("data-hint") || ""; }
	}
	document.querySelectorAll("select[data-vpn64-access]").forEach(function (sel) {
		sel.addEventListener("change", function () { accessHint(sel); });
	});

	// ---- Dialog "Geraet hinzufuegen": Ziel und Vorgabe vom Knopf des Servers
	var add = document.getElementById("vpn64-add");
	if (add) {
		add.addEventListener("show.bs.modal", function (ev) {
			var b = ev.relatedTarget;
			if (!b) { return; }
			document.getElementById("vpn64-add-form").action = "/vpn64/servers/" + encodeURIComponent(b.getAttribute("data-server")) + "/devices";
			document.getElementById("vpn64-add-server").textContent = "· " + (b.getAttribute("data-server-name") || "");
			var sel = document.getElementById("vpn64-add-access");
			sel.value = b.getAttribute("data-access") || "home";
			accessHint(sel);
		});
		add.addEventListener("shown.bs.modal", function () { document.getElementById("vpn64-add-name").focus(); });
	}
	var neu = document.getElementById("vpn64-new");
	if (neu) { neu.addEventListener("shown.bs.modal", function () { document.getElementById("vpn64-new-name").focus(); }); }

	// ---- Sprung zur Cloud-Verbindung (#vpn64-uplink): den Dialog oeffnen
	var upModal = document.getElementById("vpn64-uplink");
	if (upModal && location.hash === "#vpn64-uplink" && window.bootstrap && window.bootstrap.Modal) {
		window.bootstrap.Modal.getOrCreateInstance(upModal).show();
	}
	var newModal = document.getElementById("vpn64-cloud-new");
	if (newModal) { newModal.addEventListener("shown.bs.modal", function () { document.getElementById("vpn64-cloud-new-name").focus(); }); }

	// ---- Sprung zu einem Server (#srv-...): kurz hervorheben
	if (location.hash.indexOf("#srv-") === 0) {
		var card = document.getElementById(location.hash.slice(1));
		if (card) { card.classList.add("vpn-hit"); setTimeout(function () { card.classList.remove("vpn-hit"); }, 1600); }
	}
})();

// VPN-Client: gewaehlte .conf-Datei in das Textfeld lesen (im Browser; hochgeladen wird nur das Formular).
document.addEventListener('change', function (ev) {
  var input = ev.target;
  if (!input || !input.matches || !input.matches('input[type=file][data-vpn64-conf-file]') || !input.files || !input.files[0]) return;
  var target = document.querySelector(input.getAttribute('data-vpn64-conf-file'));
  if (!target || input.files[0].size > 65536) return;
  var reader = new FileReader();
  reader.onload = function () { target.value = String(reader.result || ''); };
  reader.readAsText(input.files[0]);
});
