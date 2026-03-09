# -*- coding: utf-8 -*-
"""
Katana Burp Extension
Integrates ProjectDiscovery's Katana web crawler with Burp Suite.
Crawl results are proxied through Burp and displayed in a clean UI.
"""

from burp import IBurpExtender, ITab, IHttpListener, IContextMenuFactory
from javax.swing import (
    JPanel, JButton, JTextField, JLabel, JScrollPane, JTable,
    JTextArea, JSplitPane, JComboBox, JCheckBox, JSpinner,
    SpinnerNumberModel, BorderFactory, SwingUtilities, JTabbedPane,
    JProgressBar, JPopupMenu, JMenuItem, SwingConstants, Box,
    BoxLayout, UIManager
)
from javax.swing.table import DefaultTableModel, DefaultTableCellRenderer
from javax.swing.border import EmptyBorder
from java.awt import (
    BorderLayout, GridBagLayout, GridBagConstraints, Insets,
    Color, Font, Dimension, FlowLayout, Cursor
)
from java.awt.event import MouseAdapter
from java.lang import Thread, Runnable
from java.util import ArrayList
import subprocess
import threading
import json
import re
import sys
import os

# ── Colour palette (light minimalist) ────────────────────────────────────────
BG_DARK       = Color(0xF4, 0xF4, 0xF6)   # main background
BG_PANEL      = Color(0xFF, 0xFF, 0xFF)   # card / panel background
BG_ROW_ODD    = Color(0xF7, 0xF8, 0xFA)
BG_ROW_EVEN   = Color(0xFF, 0xFF, 0xFF)
BG_HEADER     = Color(0xFF, 0xFF, 0xFF)
ACCENT        = Color(0xFF, 0x69, 0x00)   # Burp orange
ACCENT_HOVER  = Color(0xFF, 0x85, 0x33)
TEXT_PRIMARY  = Color(0x1A, 0x1A, 0x2A)
TEXT_MUTED    = Color(0x88, 0x88, 0x99)
TEXT_SUCCESS  = Color(0x10, 0x8A, 0x3A)
TEXT_WARNING  = Color(0xC0, 0x70, 0x00)
TEXT_ERROR    = Color(0xCC, 0x22, 0x22)
TEXT_INFO     = Color(0x22, 0x66, 0xCC)
BORDER_COLOR  = Color(0xD8, 0xD8, 0xE2)


# ── Helpers ───────────────────────────────────────────────────────────────────

def make_font(size=12, bold=False):
    style = Font.BOLD if bold else Font.PLAIN
    return Font("Segoe UI", style, size)


def make_label(text, size=12, bold=False, color=None):
    lbl = JLabel(text)
    lbl.setFont(make_font(size, bold))
    lbl.setForeground(color or TEXT_PRIMARY)
    return lbl


def make_button(text, tooltip=None):
    btn = JButton(text)
    btn.setFont(make_font(12, True))
    btn.setBackground(ACCENT)
    btn.setForeground(Color.WHITE)
    btn.setFocusPainted(False)
    btn.setBorderPainted(False)
    btn.setOpaque(True)
    btn.setCursor(Cursor(Cursor.HAND_CURSOR))
    if tooltip:
        btn.setToolTipText(tooltip)
    # Hover effect
    class HoverAdapter(MouseAdapter):
        def mouseEntered(self, e):
            btn.setBackground(ACCENT_HOVER)
        def mouseExited(self, e):
            btn.setBackground(ACCENT)
    btn.addMouseListener(HoverAdapter())
    return btn


def make_field(placeholder="", width=300, editable=True):
    field = JTextField()
    field.setFont(make_font(12))
    field.setBackground(BG_PANEL)
    field.setForeground(TEXT_PRIMARY)
    field.setCaretColor(TEXT_PRIMARY)
    field.setBorder(BorderFactory.createCompoundBorder(
        BorderFactory.createLineBorder(BORDER_COLOR, 1),
        EmptyBorder(4, 8, 4, 8)
    ))
    field.setPreferredSize(Dimension(width, 30))
    field.setEditable(editable)
    if placeholder and not editable:
        field.setText(placeholder)
    return field


def make_combo(items):
    cb = JComboBox(items)
    cb.setFont(make_font(12))
    cb.setBackground(BG_PANEL)
    cb.setForeground(TEXT_PRIMARY)
    cb.setPreferredSize(Dimension(120, 30))
    return cb


def card_panel(title=None):
    """Returns a styled card panel with optional title border."""
    p = JPanel(BorderLayout())
    p.setBackground(BG_PANEL)
    if title:
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                "  " + title + "  ",
                0, 0,
                make_font(11, True),
                ACCENT
            ),
            EmptyBorder(8, 10, 10, 10)
        ))
    else:
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER_COLOR, 1),
            EmptyBorder(8, 10, 10, 10)
        ))
    return p


# ── Katana process runner ─────────────────────────────────────────────────────

class KatanaCrawler:
    """Manages the katana subprocess and streams results back."""

    def __init__(self, callback_found, callback_log, callback_done):
        self._on_found = callback_found
        self._on_log   = callback_log
        self._on_done  = callback_done
        self._proc     = None
        self._stop_evt = threading.Event()

    # build the katana command
    def _build_cmd(self, url, opts):
        cmd = [opts.get("binary", "katana"), "-u", url]

        # proxy through Burp
        proxy = opts.get("proxy", "")
        if proxy:
            cmd += ["-proxy", proxy]

        # depth
        depth = opts.get("depth", 3)
        cmd += ["-d", str(depth)]

        # concurrency
        conc = opts.get("concurrency", 10)
        cmd += ["-c", str(conc)]

        # rate limit
        rate = opts.get("rate", 150)
        cmd += ["-rl", str(rate)]

        # timeout (seconds per request)
        timeout = opts.get("timeout", 10)
        cmd += ["-timeout", str(timeout)]

        # headless
        if opts.get("headless", False):
            cmd += ["-headless"]

        # JavaScript content parsing
        if opts.get("js_crawl", True):
            cmd += ["-jc"]

        # JavaScript link-based crawling
        if opts.get("jsl_crawl", False):
            cmd += ["-jsl"]

        # scope
        scope = opts.get("scope", "")
        if scope:
            cmd += ["-fs", scope]

        # output JSON for structured parsing
        cmd += ["-jsonl"]

        # silent mode – only print results
        cmd += ["-silent"]

        return cmd

    # Common installation locations for tools installed via Homebrew or `go install`
    EXTRA_PATHS = [
        os.path.expanduser("~/go/bin"),
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/go/bin",
    ]

    def _resolve_binary(self, name):
        """Return the absolute path to `name` by searching EXTRA_PATHS then PATH.
        Jython's ProcessBuilder ignores the env PATH when resolving the binary,
        so we must supply an absolute path ourselves."""
        if os.path.isabs(name):
            return name
        search = self.EXTRA_PATHS + os.environ.get("PATH", "").split(":")
        for directory in search:
            candidate = os.path.join(directory, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return name  # fall through and let Popen raise a useful error

    def start(self, url, opts):
        self._stop_evt.clear()
        binary = self._resolve_binary(opts.get("binary", "katana"))
        opts = dict(opts, binary=binary)
        cmd = self._build_cmd(url, opts)
        self._on_log("[*] Starting katana: " + " ".join(cmd))

        def run():
            try:
                env = os.environ.copy()
                env["PATH"] = ":".join(self.EXTRA_PATHS) + ":" + env.get("PATH", "")

                self._proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env
                )
                # read stdout line by line
                for raw in iter(self._proc.stdout.readline, b""):
                    if self._stop_evt.is_set():
                        break
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    self._parse_line(line)

                # drain stderr
                err_out = self._proc.stderr.read().decode("utf-8", errors="replace").strip()
                if err_out:
                    for ln in err_out.splitlines():
                        self._on_log("[!] " + ln)

                self._proc.wait()
                self._on_log("[*] katana exited with rc=" + str(self._proc.returncode))
            except Exception as ex:
                self._on_log("[!] Error: " + str(ex))
            finally:
                self._on_done()

        t = threading.Thread(target=run)
        t.daemon = True
        t.start()

    def stop(self):
        self._stop_evt.set()
        if self._proc:
            try:
                self._proc.terminate()
            except Exception:
                pass

    def _parse_line(self, line):
        try:
            data = json.loads(line)
            # katana v1+ nests fields under "request"/"response";
            # older builds use a flat structure.
            req  = data.get("request", {})
            resp = data.get("response", {})

            endpoint = (data.get("endpoint") or
                        req.get("endpoint") or
                        data.get("url") or "")
            method   = req.get("method") or data.get("method", "GET")
            status   = str(resp.get("status_code") or
                           data.get("status_code", ""))

            ct = (resp.get("headers", {}).get("content-type") or
                  data.get("content_type", ""))
            # katana may return content-type as a list
            if isinstance(ct, list):
                ct = ct[0] if ct else ""
            ctype = ct

            source = data.get("source") or req.get("tag", "")

            if endpoint:
                self._on_found(endpoint, method, status, ctype, source)
                self._on_log("[+] " + endpoint)
            else:
                # JSON we don't recognise – show raw so it's diagnosable
                self._on_log("[?] unrecognised json: " + line[:200])
        except (ValueError, KeyError):
            # plain URL line (non-JSON fallback)
            if line.startswith("http"):
                self._on_found(line, "", "", "", "")
                self._on_log("[+] " + line)
            elif line:
                self._on_log("    " + line)


# ── Main Burp Extension ───────────────────────────────────────────────────────

class BurpExtender(IBurpExtender, ITab, IContextMenuFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers   = callbacks.getHelpers()
        callbacks.setExtensionName("Katana Crawler")

        self._results  = []   # list of dicts
        self._crawling = False

        callbacks.registerContextMenuFactory(self)
        SwingUtilities.invokeLater(self._build_ui)

    # ── ITab ──────────────────────────────────────────────────────────────────

    def getTabCaption(self):
        return "Katana"

    def getUiComponent(self):
        return self._root

    # ── IContextMenuFactory ───────────────────────────────────────────────────

    def createMenuItems(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            return None
        menu = ArrayList()
        item = JMenuItem("Send to Katana")

        def on_send(e, msgs=messages):
            msg = msgs[0]
            service = msg.getHttpService()
            protocol = "https" if service.getProtocol() == "https" else "http"
            host = service.getHost()
            port = service.getPort()
            default_port = (443 if protocol == "https" else 80)
            if port == default_port:
                url = "{}://{}".format(protocol, host)
            else:
                url = "{}://{}:{}".format(protocol, host, port)
            # strip to origin so Katana crawls from the root
            req_info = self._helpers.analyzeRequest(msg)
            path = req_info.getUrl().getPath()
            if path and path != "/":
                url = url + path
            def _set():
                self._url_field.setText(url)
                self._set_status("URL loaded from Burp: " + url, TEXT_INFO)
            SwingUtilities.invokeLater(_set)

        item.addActionListener(on_send)
        menu.add(item)
        return menu

    # ── UI Construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        self._root = JPanel(BorderLayout())
        self._root.setBackground(BG_DARK)

        # header bar
        self._root.add(self._build_header(), BorderLayout.NORTH)

        # centre split: controls left, output right
        centre = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                            self._build_left_panel(),
                            self._build_right_panel())
        centre.setDividerLocation(340)
        centre.setDividerSize(4)
        centre.setBackground(BG_DARK)
        centre.setBorder(EmptyBorder(0, 0, 0, 0))
        self._root.add(centre, BorderLayout.CENTER)

        # status bar
        self._root.add(self._build_status_bar(), BorderLayout.SOUTH)

        self._callbacks.addSuiteTab(self)

    def _build_header(self):
        hdr = JPanel(BorderLayout())
        hdr.setBackground(BG_HEADER)
        hdr.setBorder(EmptyBorder(12, 18, 12, 18))

        left = JPanel(FlowLayout(FlowLayout.LEFT, 10, 0))
        left.setBackground(BG_HEADER)
        title = JLabel("[~] Katana Crawler")
        title.setFont(make_font(18, True))
        title.setForeground(ACCENT)
        sub = make_label("ProjectDiscovery  -  Burp Suite Integration", 11, color=TEXT_MUTED)
        left.add(title)
        left.add(sub)

        right = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 0))
        right.setBackground(BG_HEADER)
        self._version_lbl = make_label("", 10, color=TEXT_MUTED)
        right.add(self._version_lbl)

        hdr.add(left, BorderLayout.WEST)
        hdr.add(right, BorderLayout.EAST)
        return hdr

    def _build_left_panel(self):
        outer = JPanel(BorderLayout())
        outer.setBackground(BG_DARK)
        outer.setBorder(EmptyBorder(10, 10, 10, 5))

        inner = JPanel()
        inner.setLayout(BoxLayout(inner, BoxLayout.Y_AXIS))
        inner.setBackground(BG_DARK)

        # ── Target card ───────────────────────────────────────────────────────
        target_card = card_panel("Target")
        tgt_inner = JPanel(GridBagLayout())
        tgt_inner.setBackground(BG_PANEL)
        gbc = GridBagConstraints()
        gbc.insets = Insets(4, 4, 4, 4)
        gbc.fill = GridBagConstraints.HORIZONTAL

        gbc.gridx, gbc.gridy, gbc.gridwidth = 0, 0, 1
        gbc.weightx = 0
        tgt_inner.add(make_label("URL", bold=True), gbc)
        gbc.gridx = 1
        gbc.weightx = 1.0
        self._url_field = make_field("https://example.com", 220)
        tgt_inner.add(self._url_field, gbc)

        target_card.add(tgt_inner, BorderLayout.CENTER)
        inner.add(target_card)
        inner.add(Box.createVerticalStrut(8))

        # ── Proxy card ────────────────────────────────────────────────────────
        proxy_card = card_panel("Burp Proxy")
        prx_inner = JPanel(GridBagLayout())
        prx_inner.setBackground(BG_PANEL)
        gbc2 = GridBagConstraints()
        gbc2.insets = Insets(4, 4, 4, 4)
        gbc2.fill = GridBagConstraints.HORIZONTAL

        gbc2.gridx, gbc2.gridy, gbc2.weightx = 0, 0, 0
        prx_inner.add(make_label("Proxy", bold=True), gbc2)
        gbc2.gridx = 1
        gbc2.weightx = 1.0
        self._proxy_field = make_field("", 180)
        self._proxy_field.setText("http://127.0.0.1:8080")
        prx_inner.add(self._proxy_field, gbc2)

        gbc2.gridx, gbc2.gridy, gbc2.weightx = 0, 1, 0
        prx_inner.add(make_label("Binary", bold=True), gbc2)
        gbc2.gridx = 1
        gbc2.weightx = 1.0
        self._binary_field = make_field("", 180)
        self._binary_field.setText("katana")
        prx_inner.add(self._binary_field, gbc2)

        proxy_card.add(prx_inner, BorderLayout.CENTER)
        inner.add(proxy_card)
        inner.add(Box.createVerticalStrut(8))

        # ── Options card ─────────────────────────────────────────────────────
        opts_card = card_panel("Crawler Options")
        opts_inner = JPanel(GridBagLayout())
        opts_inner.setBackground(BG_PANEL)
        go = GridBagConstraints()
        go.insets = Insets(4, 4, 4, 4)
        go.fill = GridBagConstraints.HORIZONTAL

        def add_row(label, widget, row):
            go.gridx, go.gridy, go.weightx = 0, row, 0
            opts_inner.add(make_label(label, bold=True), go)
            go.gridx = 1
            go.weightx = 1.0
            opts_inner.add(widget, go)

        self._depth_spinner = JSpinner(SpinnerNumberModel(3, 1, 20, 1))
        self._depth_spinner.getEditor().getTextField().setFont(make_font(12))
        add_row("Depth", self._depth_spinner, 0)

        self._conc_spinner = JSpinner(SpinnerNumberModel(10, 1, 100, 1))
        self._conc_spinner.getEditor().getTextField().setFont(make_font(12))
        add_row("Concurrency", self._conc_spinner, 1)

        self._rate_spinner = JSpinner(SpinnerNumberModel(150, 10, 1000, 10))
        self._rate_spinner.getEditor().getTextField().setFont(make_font(12))
        add_row("Rate Limit", self._rate_spinner, 2)

        self._timeout_spinner = JSpinner(SpinnerNumberModel(10, 1, 120, 1))
        self._timeout_spinner.getEditor().getTextField().setFont(make_font(12))
        add_row("Timeout (s)", self._timeout_spinner, 3)

        self._scope_field = make_field("", 180)
        add_row("Scope Regex", self._scope_field, 4)

        self._js_chk = JCheckBox("JavaScript crawl (--jc)")
        self._js_chk.setFont(make_font(12))
        self._js_chk.setBackground(BG_PANEL)
        self._js_chk.setForeground(TEXT_PRIMARY)
        self._js_chk.setSelected(True)
        go.gridx, go.gridy, go.gridwidth, go.weightx = 0, 5, 2, 1.0
        opts_inner.add(self._js_chk, go)

        self._headless_chk = JCheckBox("Headless mode (Chrome)")
        self._headless_chk.setFont(make_font(12))
        self._headless_chk.setBackground(BG_PANEL)
        self._headless_chk.setForeground(TEXT_PRIMARY)
        go.gridy = 6
        opts_inner.add(self._headless_chk, go)

        self._jsl_chk = JCheckBox("JS link crawl (--jsl)")
        self._jsl_chk.setFont(make_font(12))
        self._jsl_chk.setBackground(BG_PANEL)
        self._jsl_chk.setForeground(TEXT_PRIMARY)
        self._jsl_chk.setToolTipText("Extract endpoints from JS files via link-based crawling")
        go.gridy = 7
        opts_inner.add(self._jsl_chk, go)

        opts_card.add(opts_inner, BorderLayout.CENTER)
        inner.add(opts_card)
        inner.add(Box.createVerticalStrut(8))

        # ── Action buttons ────────────────────────────────────────────────────
        btn_panel = JPanel(GridBagLayout())
        btn_panel.setBackground(BG_DARK)
        gb = GridBagConstraints()
        gb.fill = GridBagConstraints.HORIZONTAL
        gb.insets = Insets(2, 0, 2, 0)
        gb.weightx = 1.0

        self._start_btn = make_button("> Start Crawl", "Launch katana crawler")
        self._start_btn.setPreferredSize(Dimension(280, 36))
        gb.gridy = 0
        btn_panel.add(self._start_btn, gb)

        self._stop_btn = make_button("[] Stop", "Stop the current crawl")
        self._stop_btn.setBackground(Color(0xCC, 0x33, 0x33))
        self._stop_btn.setPreferredSize(Dimension(280, 36))
        self._stop_btn.setEnabled(False)
        gb.gridy = 1
        btn_panel.add(self._stop_btn, gb)

        self._clear_btn = make_button("X  Clear Results", "Clear all results")
        self._clear_btn.setBackground(Color(0xAA, 0xAA, 0xBB))
        self._clear_btn.setPreferredSize(Dimension(280, 36))
        gb.gridy = 2
        btn_panel.add(self._clear_btn, gb)

        inner.add(btn_panel)

        outer.add(inner, BorderLayout.NORTH)
        scroll = JScrollPane(outer)
        scroll.setBorder(BorderFactory.createEmptyBorder())
        scroll.getViewport().setBackground(BG_DARK)
        scroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER)

        # wire buttons
        self._start_btn.addActionListener(lambda e: self._start_crawl())
        self._stop_btn.addActionListener(lambda e: self._stop_crawl())
        self._clear_btn.addActionListener(lambda e: self._clear_results())

        return scroll

    def _build_right_panel(self):
        tabs = JTabbedPane()
        tabs.setBackground(BG_DARK)
        tabs.setForeground(TEXT_PRIMARY)
        tabs.setFont(make_font(12, True))

        tabs.addTab("  Results  ", self._build_results_tab())
        tabs.addTab("  Log  ",     self._build_log_tab())

        return tabs

    def _build_results_tab(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG_DARK)
        panel.setBorder(EmptyBorder(8, 8, 8, 8))

        # toolbar
        toolbar = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        toolbar.setBackground(BG_DARK)

        self._filter_field = make_field("", 220)
        self._filter_field.setToolTipText("Filter results (regex)")
        toolbar.add(make_label("Filter:", bold=True))
        toolbar.add(self._filter_field)

        filter_btn = make_button("Apply")
        filter_btn.setPreferredSize(Dimension(80, 28))
        filter_btn.addActionListener(lambda e: self._apply_filter())
        toolbar.add(filter_btn)

        self._result_count_lbl = make_label("0 endpoints", color=TEXT_MUTED)
        toolbar.add(self._result_count_lbl)

        export_btn = make_button("Export")
        export_btn.setBackground(Color(0x22, 0x99, 0x66))
        export_btn.setPreferredSize(Dimension(80, 28))
        export_btn.addActionListener(lambda e: self._export_results())
        toolbar.add(export_btn)

        panel.add(toolbar, BorderLayout.NORTH)

        # table
        cols = ["URL / Endpoint", "Method", "Status", "Content-Type", "Source"]
        self._table_model = DefaultTableModel(cols, 0) 
        self._table_model.setColumnIdentifiers(cols)

        class ReadOnlyModel(DefaultTableModel):
            def isCellEditable(self, row, col):
                return False

        self._table_model = ReadOnlyModel([], cols)

        self._table = JTable(self._table_model)
        self._table.setBackground(BG_ROW_EVEN)
        self._table.setForeground(TEXT_PRIMARY)
        self._table.setFont(make_font(11))
        self._table.setGridColor(BORDER_COLOR)
        self._table.setRowHeight(22)
        self._table.setShowGrid(True)
        self._table.setIntercellSpacing(Dimension(1, 1))
        self._table.setFillsViewportHeight(True)
        self._table.setSelectionBackground(Color(0xFF, 0x88, 0x22))
        self._table.setSelectionForeground(Color.WHITE)
        self._table.getTableHeader().setBackground(BG_HEADER)
        self._table.getTableHeader().setForeground(ACCENT)
        self._table.getTableHeader().setFont(make_font(11, True))
        self._table.getTableHeader().setBorder(
            BorderFactory.createLineBorder(BORDER_COLOR, 1))

        # column widths
        col_widths = [500, 70, 60, 180, 130]
        for i, w in enumerate(col_widths):
            self._table.getColumnModel().getColumn(i).setPreferredWidth(w)

        # alternating row colours
        class StripeRenderer(DefaultTableCellRenderer):
            def getTableCellRendererComponent(self, table, value,
                                              selected, focused, row, col):
                c = DefaultTableCellRenderer.getTableCellRendererComponent(
                    self, table, value, selected, focused, row, col)
                if not selected:
                    c.setBackground(BG_ROW_ODD if row % 2 == 0 else BG_ROW_EVEN)
                    c.setForeground(TEXT_PRIMARY)
                return c

        renderer = StripeRenderer()
        for i in range(len(cols)):
            self._table.getColumnModel().getColumn(i).setCellRenderer(renderer)

        # right-click context menu
        popup = JPopupMenu()
        copy_url  = JMenuItem("Copy URL")
        send_rptr = JMenuItem("Send to Repeater")
        send_scan = JMenuItem("Send to Active Scan")
        popup.add(copy_url)
        popup.add(send_rptr)
        popup.add(send_scan)

        copy_url.addActionListener(lambda e: self._copy_url())
        send_rptr.addActionListener(lambda e: self._send_to_repeater())
        send_scan.addActionListener(lambda e: self._send_to_active_scan())

        class PopupListener(MouseAdapter):
            def mousePressed(self_, e):
                if e.isPopupTrigger():
                    popup.show(e.getComponent(), e.getX(), e.getY())
            def mouseReleased(self_, e):
                if e.isPopupTrigger():
                    popup.show(e.getComponent(), e.getX(), e.getY())

        self._table.addMouseListener(PopupListener())

        scroll = JScrollPane(self._table)
        scroll.setBackground(BG_DARK)
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1))
        scroll.getViewport().setBackground(BG_ROW_EVEN)
        panel.add(scroll, BorderLayout.CENTER)

        return panel

    def _build_log_tab(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG_DARK)
        panel.setBorder(EmptyBorder(8, 8, 8, 8))

        self._log_area = JTextArea()
        self._log_area.setBackground(Color(0xFA, 0xFA, 0xFC))
        self._log_area.setForeground(TEXT_PRIMARY)
        self._log_area.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._log_area.setEditable(False)
        self._log_area.setLineWrap(True)
        self._log_area.setWrapStyleWord(False)
        self._log_area.setCaretColor(TEXT_PRIMARY)
        self._log_area.setBorder(EmptyBorder(6, 8, 6, 8))

        scroll = JScrollPane(self._log_area)
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1))
        scroll.getViewport().setBackground(Color(0xFA, 0xFA, 0xFC))
        panel.add(scroll, BorderLayout.CENTER)

        clear_log = make_button("Clear Log")
        clear_log.setBackground(Color(0xAA, 0xAA, 0xBB))
        clear_log.setPreferredSize(Dimension(120, 28))
        bottom = JPanel(FlowLayout(FlowLayout.RIGHT))
        bottom.setBackground(BG_DARK)
        bottom.add(clear_log)
        panel.add(bottom, BorderLayout.SOUTH)

        clear_log.addActionListener(lambda e: self._log_area.setText(""))
        return panel

    def _build_status_bar(self):
        bar = JPanel(FlowLayout(FlowLayout.LEFT, 12, 4))
        bar.setBackground(BG_HEADER)
        bar.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER_COLOR))

        self._status_lbl  = make_label("Ready", 11, color=TEXT_MUTED)
        self._progress    = JProgressBar()
        self._progress.setIndeterminate(False)
        self._progress.setPreferredSize(Dimension(140, 14))
        self._progress.setBackground(BG_PANEL)
        self._progress.setForeground(ACCENT)
        self._progress.setBorderPainted(False)
        self._progress.setVisible(False)

        bar.add(self._status_lbl)
        bar.add(self._progress)
        return bar

    # ── Crawl control ─────────────────────────────────────────────────────────

    def _start_crawl(self):
        url = self._url_field.getText().strip()
        if not url:
            self._set_status("Please enter a target URL.", TEXT_ERROR)
            return
        if not url.startswith("http"):
            self._set_status("URL must start with http:// or https://", TEXT_ERROR)
            return

        self._crawling = True
        self._start_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._progress.setVisible(True)
        self._progress.setIndeterminate(True)
        self._set_status("Crawling " + url + " ...", TEXT_INFO)
        self._log("=" * 60)
        self._log("[*] Target: " + url)

        opts = {
            "proxy":       self._proxy_field.getText().strip(),
            "binary":      self._binary_field.getText().strip() or "katana",
            "depth":       self._depth_spinner.getValue(),
            "concurrency": self._conc_spinner.getValue(),
            "rate":        self._rate_spinner.getValue(),
            "timeout":     self._timeout_spinner.getValue(),
            "js_crawl":    self._js_chk.isSelected(),
            "jsl_crawl":   self._jsl_chk.isSelected(),
            "headless":    self._headless_chk.isSelected(),
            "scope":       self._scope_field.getText().strip(),
        }

        self._crawler = KatanaCrawler(
            callback_found=self._on_result,
            callback_log=self._log,
            callback_done=self._on_crawl_done
        )
        self._crawler.start(url, opts)

    def _stop_crawl(self):
        if hasattr(self, "_crawler"):
            self._crawler.stop()
        self._set_status("Stopping ...", TEXT_WARNING)

    def _on_result(self, url, method, status, ctype, source):
        self._results.append({
            "url": url, "method": method,
            "status": status, "ctype": ctype, "source": source
        })
        SwingUtilities.invokeLater(lambda: self._add_table_row(
            url, method, status, ctype, source))

    def _add_table_row(self, url, method, status, ctype, source):
        self._table_model.addRow([url, method, status, ctype, source])
        count = self._table_model.getRowCount()
        self._result_count_lbl.setText(str(count) + " endpoints")
        # auto-scroll
        last = count - 1
        self._table.scrollRectToVisible(
            self._table.getCellRect(last, 0, True))

    def _on_crawl_done(self):
        self._crawling = False
        SwingUtilities.invokeLater(self._crawl_done_ui)

    def _crawl_done_ui(self):
        self._start_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._progress.setVisible(False)
        self._progress.setIndeterminate(False)
        count = self._table_model.getRowCount()
        self._set_status(
            "Crawl complete - {} endpoints discovered.".format(count),
            TEXT_SUCCESS
        )
        self._log("[*] Crawl finished. {} endpoints found.".format(count))

    def _clear_results(self):
        self._results = []
        while self._table_model.getRowCount() > 0:
            self._table_model.removeRow(0)
        self._result_count_lbl.setText("0 endpoints")
        self._set_status("Results cleared.", TEXT_MUTED)

    # ── Filter & Export ───────────────────────────────────────────────────────

    def _apply_filter(self):
        pattern = self._filter_field.getText().strip()
        while self._table_model.getRowCount() > 0:
            self._table_model.removeRow(0)
        matched = 0
        for r in self._results:
            try:
                if not pattern or re.search(pattern, r["url"], re.IGNORECASE):
                    self._table_model.addRow(
                        [r["url"], r["method"], r["status"], r["ctype"], r["source"]])
                    matched += 1
            except re.error:
                self._set_status("Invalid regex pattern.", TEXT_ERROR)
                return
        self._result_count_lbl.setText("{} / {} endpoints".format(matched, len(self._results)))

    def _export_results(self):
        from javax.swing import JFileChooser
        from javax.swing.filechooser import FileNameExtensionFilter
        chooser = JFileChooser()
        chooser.setDialogTitle("Export Results")
        chooser.addChoosableFileFilter(FileNameExtensionFilter("JSON (*.json)", ["json"]))
        chooser.addChoosableFileFilter(FileNameExtensionFilter("Text (*.txt)", ["txt"]))
        chooser.setAcceptAllFileFilterUsed(True)
        ret = chooser.showSaveDialog(self._root)
        if ret == JFileChooser.APPROVE_OPTION:
            path = chooser.getSelectedFile().getAbsolutePath()
            try:
                if path.endswith(".json"):
                    with open(path, "w") as f:
                        json.dump(self._results, f, indent=2)
                else:
                    with open(path, "w") as f:
                        for r in self._results:
                            f.write(r["url"] + "\n")
                self._set_status("Exported {} results to {}".format(
                    len(self._results), path), TEXT_SUCCESS)
            except Exception as ex:
                self._set_status("Export failed: " + str(ex), TEXT_ERROR)

    # ── Context menu actions ──────────────────────────────────────────────────

    def _selected_url(self):
        row = self._table.getSelectedRow()
        if row < 0:
            return None
        return str(self._table_model.getValueAt(row, 0))

    def _copy_url(self):
        url = self._selected_url()
        if url:
            from java.awt import Toolkit
            from java.awt.datatransfer import StringSelection
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                StringSelection(url), None)
            self._set_status("Copied: " + url, TEXT_SUCCESS)

    def _send_to_repeater(self):
        url = self._selected_url()
        if not url:
            return
        try:
            row = self._table.getSelectedRow()
            method = str(self._table_model.getValueAt(row, 1)) or "GET"
            parsed = self._helpers.analyzeRequest(
                self._helpers.buildHttpService(
                    *self._parse_url(url)), 
                self._helpers.buildHttpMessage(
                    self._make_headers(method, url), None)
            )
            http_service = self._helpers.buildHttpService(*self._parse_url(url))
            req = self._helpers.buildHttpMessage(
                self._make_headers(method, url), None)
            self._callbacks.sendToRepeater(
                http_service.getHost(),
                http_service.getPort(),
                http_service.getProtocol() == "https",
                req,
                "Katana"
            )
            self._set_status("Sent to Repeater: " + url, TEXT_SUCCESS)
        except Exception as ex:
            self._set_status("Error sending to Repeater: " + str(ex), TEXT_ERROR)

    def _send_to_active_scan(self):
        url = self._selected_url()
        if not url:
            return
        try:
            http_service = self._helpers.buildHttpService(*self._parse_url(url))
            req = self._helpers.buildHttpMessage(
                self._make_headers("GET", url), None)
            self._callbacks.doActiveScan(
                http_service.getHost(),
                http_service.getPort(),
                http_service.getProtocol() == "https",
                req
            )
            self._set_status("Sent to Active Scan: " + url, TEXT_SUCCESS)
        except Exception as ex:
            self._set_status("Error sending to Scanner: " + str(ex), TEXT_ERROR)

    # ── Utility ───────────────────────────────────────────────────────────────

    def _parse_url(self, url):
        """Returns (host, port, use_https) from a URL string."""
        https = url.startswith("https")
        url_no_scheme = url.split("://", 1)[-1]
        host_path = url_no_scheme.split("/")[0]
        if ":" in host_path:
            host, port_str = host_path.rsplit(":", 1)
            port = int(port_str)
        else:
            host = host_path
            port = 443 if https else 80
        return host, port, https

    def _make_headers(self, method, url):
        """Build minimal HTTP request headers list."""
        https = url.startswith("https")
        url_no_scheme = url.split("://", 1)[-1]
        parts = url_no_scheme.split("/", 1)
        host = parts[0]
        path = "/" + parts[1] if len(parts) > 1 else "/"
        headers = ArrayList()
        headers.add("{} {} HTTP/1.1".format(method or "GET", path))
        headers.add("Host: " + host)
        headers.add("User-Agent: Mozilla/5.0 (compatible; KatanaBurp)")
        headers.add("Accept: */*")
        headers.add("Connection: close")
        return headers

    def _log(self, msg):
        # Suppress noisy Java TLS warnings about invalid SNI hostnames (underscores
        # in Akamai/CDN names). These are benign Burp/JVM-level messages.
        if "Illegal server name" in msg or "illegal_parameter" in msg:
            return
        def _do():
            self._log_area.append(msg + "\n")
            self._log_area.setCaretPosition(self._log_area.getDocument().getLength())
        SwingUtilities.invokeLater(_do)

    def _set_status(self, msg, color=None):
        def _do():
            self._status_lbl.setText(msg)
            self._status_lbl.setForeground(color or TEXT_MUTED)
        SwingUtilities.invokeLater(_do)
