// Network Scanner sidebar page. Device names come from the network: text only, never HTML.
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
};
const ipNumber = (ip) => ip.split(".").reduce((a, b) => a * 256 + Number(b), 0);
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "never");

const CSS = `
:host{display:block;min-height:100%;background:var(--primary-background-color);color:var(--primary-text-color);font-family:var(--paper-font-body1_-_font-family,Roboto,system-ui,sans-serif);font-size:14px}
header{display:flex;align-items:center;gap:8px;height:56px;padding:0 12px;background:var(--app-header-background-color);color:var(--app-header-text-color);border-bottom:1px solid var(--divider-color)}
h1{font-size:20px;font-weight:400;margin:0 auto 0 0}
main{max-width:1100px;margin:0 auto;padding:16px}
button,input{font:inherit;color:var(--primary-text-color);background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:8px;padding:9px 12px}
button{cursor:pointer}button:disabled{opacity:.6;cursor:default}
.go{background:var(--primary-color);border-color:var(--primary-color);color:var(--text-primary-color);font-weight:600;font-size:16px;padding:10px 40px}
.bar{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:12px}.bar input{flex:1;min-width:180px}
.status{color:var(--secondary-text-color);margin-bottom:12px}
.card{background:var(--card-background-color);border:1px solid var(--divider-color);border-radius:12px;overflow-x:auto}
table{width:100%;border-collapse:collapse;white-space:nowrap}
th,td{text-align:left;padding:11px 14px;border-bottom:1px solid var(--divider-color)}
th{color:var(--secondary-text-color);cursor:pointer}tr:last-child td{border-bottom:0}
tr.off{color:var(--secondary-text-color)}small{display:block;color:var(--secondary-text-color)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--success-color,#43a047);margin-right:8px}.off .dot{background:var(--disabled-text-color,#999)}
.name{font-weight:600}.edit{border:0;background:none;padding:0 6px}
.new{color:var(--warning-color,#e67e00);border:1px solid;border-radius:4px;font-size:11px;font-weight:700;padding:0 5px;margin-left:6px}
.chip{display:inline-block;border:1px solid var(--divider-color);border-radius:10px;padding:0 8px;margin-right:4px;font-size:12px}
a{color:var(--primary-color)}.empty{padding:40px;text-align:center;color:var(--secondary-text-color)}`;

class NetworkScannerPanel extends HTMLElement {
  set hass(hass) {
    this._hass = hass;
    if (this._menu) this._menu.hass = hass;
    if (!this.shadowRoot) this._build();
  }
  set narrow(narrow) {
    this._narrow = narrow;
    if (this._menu) this._menu.narrow = narrow;
  }
  connectedCallback() {
    // pick up the scheduled scans while the page is open
    this._timer = setInterval(() => !this._busy && this.shadowRoot && this._load("devices"), 30000);
  }
  disconnectedCallback() {
    clearInterval(this._timer);
  }

  _build() {
    this._data = { configured: true, devices: [] };
    this._sort = "ip";
    this._dir = 1;
    const root = this.attachShadow({ mode: "open" });
    this._menu = el("ha-menu-button", { hass: this._hass, narrow: this._narrow });
    this._button = el("button", { className: "go", textContent: "Scan", onclick: () => this._load("scan") });
    this._search = el("input", { placeholder: "Search name, IP, maker, type", oninput: () => this._render() });
    this._status = el("div", { className: "status" });
    this._body = el("tbody");
    const heads = [["name", "Name"], ["ip", "IP address"], ["type", "Type"], ["maker", "Maker"], ["mac", "MAC address"]].map(([key, title]) =>
      el("th", { textContent: title, onclick: () => {
        this._dir = this._sort === key ? -this._dir : 1;
        this._sort = key;
        this._render();
      } }));
    root.append(
      el("style", { textContent: CSS }),
      el("header", {}, this._menu, el("h1", { textContent: "Network Scanner" })),
      el("main", {},
        el("div", { className: "bar" }, this._button, this._search),
        this._status,
        el("div", { className: "card" }, el("table", {}, el("thead", {}, el("tr", {}, ...heads, el("th", { textContent: "Services" }))), this._body)))
    );
    this._load("devices");
  }

  async _load(command, extra = {}) {
    const scanning = command === "scan";
    if (scanning) {
      this._busy = true;
      this._button.disabled = true;
      this._button.textContent = "Scanning…";
      this._status.textContent = "Searching your network. This can take a minute.";
    }
    try {
      this._data = await this._hass.callWS({ type: `network_scanner/${command}`, ...extra });
      this._error = "";
    } catch (err) {
      this._error = err.message || "Something went wrong";
    }
    if (scanning) {
      this._busy = false;
      this._button.disabled = false;
      this._button.textContent = "Scan";
    }
    if (!this._busy) this._render();
  }

  _rename(device) {
    const name = prompt(`Name for ${device.ip || device.mac}`, device.name);
    if (name && name.trim()) this._load("name", { entry_id: device.entry_id, mac: device.mac, name });
  }

  _render() {
    const data = this._data;
    const all = data.devices;
    const online = all.filter((d) => d.online).length;
    this._status.textContent = this._error
      || (!data.configured ? "Add your network first: Settings > Devices & services > Add integration > Network Scanner."
        : data.failed ? "The last scan failed. Check the Home Assistant logs."
        : data.last_scan ? `${online} online, ${all.length - online} offline. Last scan ${when(data.last_scan)}.`
        : "Press Scan to search your network.");

    const query = this._search.value.toLowerCase();
    const value = (d) => (this._sort === "ip" ? ipNumber(d.ip || "0") : (d[this._sort] || "").toLowerCase());
    const shown = all
      .filter((d) => [d.name, d.ip, d.maker, d.type, d.mac, d.model].join(" ").toLowerCase().includes(query))
      .sort((a, b) => b.online - a.online || (value(a) > value(b) ? this._dir : value(a) < value(b) ? -this._dir : 0));

    const rows = shown.map((d) => {
      const name = el("td", {}, el("span", { className: "dot", title: d.online ? "Online" : "Offline" }),
        el("span", { className: "name", textContent: d.name || "Unnamed device" }),
        el("button", { className: "edit", title: "Rename", textContent: "✎", onclick: () => this._rename(d) }));
      if (!d.saved && d.first_seen && Date.now() - new Date(d.first_seen) < 864e5) name.append(el("span", { className: "new", textContent: "NEW" }));
      if (!d.online) name.append(el("small", { textContent: `Last seen ${when(d.last_seen)}` }));
      else if (d.model) name.append(el("small", { textContent: d.model }));
      const ip = d.web && d.online
        ? el("a", { href: `${d.web}://${d.ip}`, target: "_blank", rel: "noopener noreferrer", textContent: d.ip })
        : d.ip || "—";
      return el("tr", { className: d.online ? "" : "off" }, name, el("td", {}, ip), el("td", { textContent: d.type || "—" }),
        el("td", { textContent: d.maker || "—" }), el("td", { textContent: d.mac }),
        el("td", {}, ...d.services.map((s) => el("span", { className: "chip", textContent: s }))));
    });
    if (!rows.length) rows.push(el("tr", {}, el("td", { colSpan: 6, className: "empty", textContent: all.length ? "Nothing matches that search." : "No devices yet. Press Scan." })));
    this._body.replaceChildren(...rows);
  }
}
customElements.define("network-scanner-panel", NetworkScannerPanel);
