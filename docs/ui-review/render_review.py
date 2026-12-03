"""Paint the GPUI shell from the layout constants and Quiet light tokens.

This is a measurement of crates/ghidrust-gui GPUI code, not a redesign.
`before` matches the shell before the hierarchy pass.
`after` matches the shell after menu anchoring and section/row/panel/code surfaces.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Quiet light, crates/ghidrust-core/src/theme.rs quiet_colors(Light)
SURFACE = "#F2F3F6"
CONTAINER = "#E4E6EA"
HIGH = "#DCDEE2"  # surface_container_high = container - 8
LOW = "#EEEFF2"  # surface - 4
ON = "#16181D"
VARIANT = "#5C616A"
OUTLINE = "#B8BCC4"  # outline + 16
PRIMARY = "#4C63E0"
ON_PRIMARY = "#F4F6FC"
P_CONTAINER = "#DCE3FF"
# primary at 12% over container
HOVER = "#D6D9E8"

MENUS = [
    "File",
    "Edit",
    "Analysis",
    "Navigation",
    "Search",
    "Select",
    "Tools",
    "Graph",
    "Window",
    "Debugger",
    "Network",
    "Help",
]
FILE_ITEMS = [
    "New Project…",
    "Open Project…",
    "Open / Load binary…",
    "Import binary into project…",
    "Add To Program…",
    "Batch Import…",
    "Save analysis results…",
    "Save As…",
    "Export Program…",
    "Load PDB File…",
    "Parse C Source…",
    "Print…",
    "Close program",
    "Exit",
]

PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
  html, body {{ margin: 0; background: {surface}; color: {on};
    font-family: "Segoe UI", sans-serif; font-size: 14px; }}
  .shell {{ width: 1280px; height: 800px; display: flex; flex-direction: column;
    background: {surface}; position: relative; overflow: hidden; }}
  .bar {{ height: 40px; display: flex; align-items: center; gap: 8px;
    padding: 0 8px; background: {surface}; border-bottom: 1px solid {outline};
    flex: none; }}
  .brand {{ padding: 0 8px; font-size: 14px; font-weight: 500; }}
  .menus {{ display: flex; align-items: center; flex: 1; overflow: {menu_overflow}; gap: 0; }}
  .mtitle {{ position: relative; height: 32px; padding: 0 8px; border-radius: 8px;
    font-size: 13px; display: flex; align-items: center; white-space: nowrap; }}
  .mtitle.on {{ background: {pcon}; }}
  .search {{ width: 220px; height: 32px; border-radius: 8px; background: {high};
    display: flex; align-items: center; gap: 8px; padding: 0 8px; color: {variant};
    font-size: 14px; flex: none; }}
  .iconbtn {{ width: 32px; height: 32px; border-radius: 8px; display: flex;
    align-items: center; justify-content: center; flex: none; }}
  .body {{ flex: 1; display: flex; min-height: 0; }}
  .rail {{ width: 80px; background: {surface}; border-right: 1px solid {outline};
    display: flex; flex-direction: column; align-items: center; padding: 8px 0; flex: none; }}
  .rail .sp {{ flex: 1; }}
  .railbtn {{ width: 80px; display: flex; flex-direction: column; align-items: center;
    gap: 2px; padding: 4px 0; color: {variant}; font-size: 12px; }}
  .pill {{ width: 56px; height: 32px; border-radius: 16px; display: flex;
    align-items: center; justify-content: center; }}
  .railbtn.on {{ color: {on}; }}
  .railbtn.on .pill {{ background: {pcon}; }}
  .main {{ flex: 1; min-width: 0; display: flex; flex-direction: column; background: {page}; }}
  .rowline {{ display: flex; min-height: 0; flex: 1; }}
  .status {{ height: 28px; padding: 0 12px; display: flex; align-items: center;
    background: {high}; color: {variant}; font-size: 12px; border-top: 1px solid {outline}; }}
  .cardwrap {{ flex: 1; display: flex; align-items: center; justify-content: center; background: {surface}; }}
  .card {{ width: 560px; max-height: 640px; padding: 24px; border-radius: 28px;
    background: {container}; display: flex; flex-direction: column; gap: 8px; }}
  .title16 {{ font-size: 16px; }}
  .body14 {{ font-size: 14px; color: {on}; }}
  .muted {{ font-size: 14px; color: {variant}; }}
  .filled {{ height: {btn_h}px; padding: 0 16px; border-radius: 8px; background: {primary};
    color: {on_primary}; font-size: 14px; display: inline-flex; align-items: center; }}
  .actions {{ display: flex; gap: 8px; }}
  .menu {{ position: absolute; top: 40px; left: 8px; width: 280px; background: {container};
    border: 1px solid {outline}; border-radius: 8px; z-index: 5; {menu_extra} }}
  .menu.under {{ position: absolute; top: 100%; left: 0; z-index: 6; }}
  .mitem {{ height: 32px; padding: 0 12px; display: flex; align-items: center;
    justify-content: space-between; font-size: {item_size}px; }}
  .mitem.hot {{ background: {hover}; }}
  .tree {{ width: 240px; background: {tree_bg}; border-right: 1px solid {outline};
    display: flex; flex-direction: column; flex: none; }}
  .tabs {{ display: flex; gap: 4px; padding: 4px; }}
  .btn {{ height: 32px; padding: 0 12px; border-radius: 8px; font-size: 14px;
    display: flex; align-items: center; color: {on}; box-sizing: border-box; }}
  .hosthead .btn, .tabstrip .btn, .dockbar .btn, .dhead .btn, .tabs .btn, .actions .btn {{
    display: inline-flex; width: auto; }}
  .btn.on {{ background: {pcon}; }}
  .btn.hover {{ background: {hover}; }}
  .head12 {{ font-size: 12px; color: {variant}; padding: 8px 8px 0; }}
  .section {{ height: 32px; padding: 0 12px; display: flex; align-items: center;
    background: {container}; border-bottom: 1px solid {outline}; color: {variant};
    font-size: 12px; font-weight: 500; letter-spacing: 1px; }}
  .flat {{ height: 32px; padding: 0 8px; display: flex; align-items: center;
    font-family: Consolas, monospace; font-size: 13px; background: {flat_bg}; }}
  .flat.on {{ background: {pcon}; }}
  .flat.ui {{ font-family: "Segoe UI", sans-serif; font-size: 14px; background: transparent; padding: 0 12px; }}
  .flat.ui.on {{ background: {pcon}; }}
  .split {{ flex: 1; display: flex; min-width: 0; }}
  .listing {{ flex: 1; background: {list_bg}; border-right: 1px solid {outline}; min-width: 0; }}
  .decomp {{ flex: 1; background: {decomp_bg}; min-width: 0; }}
  .cols {{ height: 36px; display: flex; align-items: center; padding: 0 8px; gap: 8px;
    border-bottom: 1px solid {outline}; font-size: 12px; color: {variant}; }}
  .cols.after {{ height: 32px; background: {container}; letter-spacing: 1px; font-weight: 500; }}
  .insn {{ height: {insn_h}px; display: flex; align-items: center; padding: 0 8px; gap: 8px;
    font-family: Consolas, monospace; font-size: 13px; }}
  .insn.on {{ background: {pcon}; }}
  .name {{ font-size: 14px; padding: 0 12px; height: 32px; display: flex; align-items: center; }}
  .dhead {{ height: 32px; display: flex; align-items: center; gap: 8px; padding: 0 8px;
    border-bottom: 1px solid {outline}; }}
  .dhead.after {{ background: {container}; }}
  .mono {{ font-family: Consolas, monospace; font-size: 13px; padding: 2px 8px; white-space: pre; }}
  .tool {{ flex: 1; background: {tool_bg}; overflow: hidden; padding: {tool_pad}; display: flex; flex-direction: column; gap: {tool_gap}px; }}
  .bottom {{ height: 176px; background: {container}; border-top: 1px solid {outline};
    display: flex; flex-direction: column; }}
  .dockbar {{ height: 40px; display: flex; align-items: center; gap: 8px; padding: 0 8px; }}
  .host {{ flex: 1; display: flex; flex-direction: column; background: {host_bg}; min-width: 0; }}
  .hosthead {{ display: flex; flex-wrap: wrap; align-items: center; gap: 4px;
    padding: 8px 12px; border-bottom: 1px solid {outline}; background: {host_head}; }}
  .tabstrip {{ height: 40px; display: flex; align-items: center; gap: 4px; padding: 0 8px;
    overflow: hidden; background: {tab_bg}; {tab_border} }}
  svg {{ display: block; }}
</style></head>
<body><div class="shell">
{bar}
<div class="body">{body}</div>
<div class="status">{status}</div>
{menu}
</div>
<script>
const file = document.querySelector("[data-file]");
const menu = document.querySelector(".menu.after");
if (file && menu) {{
  const r = file.getBoundingClientRect();
  menu.style.left = r.left + "px";
  menu.style.top = r.bottom + "px";
}}
</script>
</body></html>
"""


def icon(kind: str, color: str) -> str:
    sw = 1.75
    common = f'viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="{color}" stroke-width="{sw}" stroke-linejoin="round" stroke-linecap="round"'
    paths = {
        "search": '<circle cx="10.5" cy="10.5" r="6"/><path d="M15 15 L20.5 20.5"/>',
        "bell": '<path d="M12 3.5 L8 8.5 L7 15 L4.5 17.5 L19.5 17.5 L17 15 L16 8.5 Z"/><circle cx="12" cy="20" r="1.6"/>',
        "gear": '<circle cx="12" cy="12" r="3"/><circle cx="12" cy="12" r="6.2"/>'
        + "".join(
            f'<path d="M{12+5.2*__import__("math").cos(i*__import__("math").pi/4):.2f} {12+5.2*__import__("math").sin(i*__import__("math").pi/4):.2f} L{12+9.4*__import__("math").cos(i*__import__("math").pi/4):.2f} {12+9.4*__import__("math").sin(i*__import__("math").pi/4):.2f}"/>'
            for i in range(8)
        ),
        "folder": '<path d="M10 4 L4 4 L2 6 L2 18 L4 20 L20 20 L22 18 L22 8 L20 6 L12 6 Z"/>',
        "chip": '<path d="M7 7 H17 V17 H7 Z"/><path d="M10 10 H14 V14 H10 Z"/>'
        + '<path d="M4 9 H7 M4 12 H7 M4 15 H7 M17 9 H20 M17 12 H20 M17 15 H20 M9 4 V7 M12 4 V7 M15 4 V7 M9 17 V20 M12 17 V20 M15 17 V20"/>',
        "shield": '<path d="M12 2.5 L5 5.5 L5 11 L12 21 L19 11 L19 5.5 Z"/>',
        "play": '<path d="M8 5 L19 12 L8 19 Z"/>',
        "spark": '<path d="M12 2.5 L14.2 12 L12 21.5 L9.8 12 Z"/><path d="M2.5 12 L12 14.2 L21.5 12 L12 9.8 Z"/>',
    }
    return f"<svg {common}>{paths[kind]}</svg>"


def bar(mode: str, file_open: bool) -> str:
    titles = []
    for name in MENUS:
        on = " on" if file_open and name == "File" else ""
        menu = ""
        nested = ""
        if file_open and name == "File" and mode == "after":
            nested = file_menu("after").replace("menu after", "menu under")
        titles.append(
            f'<div class="mtitle{on}"{" data-file=1" if name == "File" else ""}>{name}{nested}</div>'
        )
    return f"""<div class="bar">
      <div class="brand">Ghidrust</div>
      <div class="menus">{"".join(titles)}</div>
      <div class="search">{icon("search", VARIANT)}Search</div>
      <div class="iconbtn">{icon("bell", VARIANT)}</div>
      <div class="iconbtn">{icon("gear", VARIANT)}</div>
    </div>"""


def rail(active: str) -> str:
    items = [
        ("Reverse", "chip"),
        ("Defend", "shield"),
        ("Debug", "play"),
        ("Project", "folder"),
    ]
    bits = []
    for label, kind in items:
        on = label == active
        color = ON if on else VARIANT
        bits.append(
            f'<div class="railbtn{" on" if on else ""}"><div class="pill">{icon(kind, color)}</div>{label}</div>'
        )
    bits.append('<div class="sp"></div>')
    bits.append(
        f'<div class="railbtn"><div class="pill">{icon("spark", VARIANT)}</div>Agent</div>'
    )
    return f'<div class="rail">{"".join(bits)}</div>'


def start(mode: str) -> str:
    recent = (
        '<div class="section">Recent</div>'
        if mode == "after"
        else '<div class="body14">Recent</div>'
    )
    return f"""<div class="cardwrap"><div class="card">
      <div class="title16">Start</div>
      <div class="muted">Open a project to reverse engineer.</div>
      <div class="actions"><div class="filled">Open project</div><div class="filled">Create project</div></div>
      {recent}
      <div class="muted">No recent projects.</div>
    </div></div>"""


def tree(mode: str) -> str:
    if mode == "after":
        head = lambda t: f'<div class="section">{t}</div>'
        row = lambda t, on=False: f'<div class="flat ui{" on" if on else ""}">{t}</div>'
        note = '<div class="name">empty module</div>'
    else:
        head = lambda t: f'<div class="head12">{t}</div>'
        row = lambda t, on=False: f'<div class="flat{" on" if on else ""}">{t}</div>'
        note = '<div class="body14">(empty module)</div>'
    return f"""<div class="tree">
      <div class="tabs"><div class="btn on">Program</div><div class="btn">Symbols</div></div>
      {head("Code (X) (1)")}
      {row(".text 0x140001000 0x200 r-x", True)}
      {head("Data (RW) (1)")}
      {row(".data 0x140002000 0x100 rw-")}
      {head("Read-only (R) (0)")}
      {note}
    </div>"""


def listing(mode: str) -> str:
    cols = "cols after" if mode == "after" else "cols"
    name = "tiny_x64.pe  0x140001000"
    rows = [
        ("140001000", "48 83 ec 28", "sub", "rsp, 0x28", True),
        ("140001004", "e8 00 00 00 00", "call", "0x140001009", False),
        ("140001009", "48 8b 05 10 20", "mov", "rax, [rip+0x2010]", False),
        ("14000100f", "48 85 c0", "test", "rax, rax", False),
        ("140001012", "74 0a", "jz", "0x14000101e", False),
    ]
    body = []
    for addr, bts, mnem, ops, on in rows:
        body.append(
            f'<div class="insn{" on" if on else ""}"><span style="width:96px">{addr}</span>'
            f'<span style="width:150px">{bts}</span><span style="width:88px">{mnem}</span><span>{ops}</span></div>'
        )
    decomp_head = (
        '<div class="dhead after"><div class="section" style="border:0;padding:0;background:transparent">Decompiler</div><div class="btn">Decompile</div></div>'
        if mode == "after"
        else '<div class="dhead"><div class="body14">Decompiler</div><div class="btn">Decompile</div></div>'
    )
    code = (
        '<div class="mono">void entry(void) {{</div><div class="mono">    sub_140001009();</div><div class="mono">}}</div>'
        if mode == "after"
        else '<div class="muted" style="padding:8px 12px">The decompiler follows the selected address.</div>'
    )
    # after still shows the code surface even with the follow line if no decomp.
    # The shipped shell shows the follow line until Decompile runs. Match that.
    if mode == "after":
        code = '<div class="muted" style="padding:8px 12px">The decompiler follows the selected address.</div>'
    return f"""<div class="split">
      <div class="listing">
        <div class="{cols}"><span style="width:96px">Address</span><span style="width:150px">Bytes</span><span style="width:88px">Mnemonic</span><span>Operands</span></div>
        <div class="name">{name}</div>
        {"".join(body)}
      </div>
      <div class="decomp">{decomp_head}{code}</div>
    </div>"""


def bottom() -> str:
    return f"""<div class="bottom">
      <div class="dockbar"><div class="btn on">Grok</div><div class="btn">Console</div><div class="btn">Start</div><div class="btn">Setup</div></div>
      <div class="muted" style="padding:8px 12px">Start opens the Grok terminal.</div>
    </div>"""


def strings(mode: str) -> str:
    rows = [
        ("0x140002100 ASCII Hello", True),
        ("0x140002120 ASCII Ghidrust", False),
        ("0x140002140 UTF-16 tiny_x64", False),
    ]
    if mode == "after":
        head = '<div class="section">Defined Strings</div><div class="section">Defined Strings (3)</div>'
        line = '<div class="name">Line: —</div>'
        drawn = []
        for text, on in rows:
            klass = "flat ui on" if on else "flat ui hover" if text.endswith("Ghidrust") else "flat ui"
            drawn.append(f'<div class="{klass}">{text}</div>')
    else:
        head = '<div class="body14">Defined Strings</div><div class="body14">Defined Strings (3)</div>'
        line = '<div class="body14">Line: —</div>'
        drawn = [
            f'<div class="btn{" on" if on else ""}">{text}</div>' for text, on in rows
        ]
    return f"""<div class="tool">
      <div class="btn">Close</div>
      {line}
      <div class="btn">Focus line</div>
      {head}
      {"".join(drawn)}
    </div>"""


def defend(mode: str) -> str:
    ips = "IPS off. privilege_required — run elevated to enable Wave-1 WFP/ALE IPS"
    return f"""<div class="host">
      <div class="hosthead"><div class="{"name" if mode == "after" else "body14"}">{ips}</div>
        <div class="btn">Enable IPS</div><div class="btn">Quarantine</div></div>
      <div class="tabstrip"><div class="btn on">Connections</div><div class="btn">Capture</div>
        <div class="btn">Alerts</div><div class="btn">Rules</div><div class="btn">Dig</div></div>
      <div style="display:flex;flex-direction:column;gap:{0 if mode == "after" else 8}px;padding:{0 if mode == "after" else 16}px">
        <div class="btn">Refresh connections</div>
        <div class="{"name" if mode == "after" else "body14"}">No connections loaded</div>
      </div>
    </div>"""


def css_vars(mode: str) -> dict:
    after = mode == "after"
    return dict(
        surface=SURFACE,
        container=CONTAINER,
        high=HIGH,
        on=ON,
        variant=VARIANT,
        outline=OUTLINE,
        primary=PRIMARY,
        on_primary=ON_PRIMARY,
        pcon=P_CONTAINER,
        hover=HOVER,
        page=SURFACE if not after else SURFACE,
        tree_bg=LOW if not after else CONTAINER,
        list_bg=SURFACE if not after else HIGH,
        decomp_bg=LOW if not after else HIGH,
        flat_bg=SURFACE if not after else "transparent",
        tool_bg=SURFACE if not after else CONTAINER,
        tool_pad="16px" if not after else "0",
        tool_gap=8 if not after else 0,
        host_bg=SURFACE if not after else CONTAINER,
        host_head="transparent" if not after else CONTAINER,
        tab_bg="transparent" if not after else CONTAINER,
        tab_border="" if not after else f"border-bottom:1px solid {OUTLINE};",
        btn_h=36 if not after else 32,
        item_size=13 if not after else 14,
        menu_extra="" if not after else "box-shadow: 0 4px 12px rgba(0,0,0,.18);",
        menu_overflow="hidden" if not after else "visible",
        insn_h=28 if not after else 32,
    )


def file_menu(mode: str) -> str:
    klass = "menu after" if mode == "after" else "menu"
    rows = []
    for i, label in enumerate(FILE_ITEMS):
        hot = " hot" if mode == "after" and i == 1 else ""
        rows.append(f'<div class="mitem{hot}">{label}</div>')
    return f'<div class="{klass}">{"".join(rows)}</div>'


def render(mode: str, kind: str) -> str:
    v = css_vars(mode)
    file_open = kind == "file"
    if kind == "start":
        body = start(mode)
        status = "Project · Open a project to start"
    elif kind == "file":
        body = start(mode)
        status = "Project · Open a project to start"
    elif kind == "reverse":
        body = rail("Reverse") + f'<div class="main"><div class="rowline">{tree(mode)}{listing(mode)}</div>{bottom()}</div>'
        status = "Reverse · Open a project to start"
    elif kind == "strings":
        body = rail("Reverse") + f'<div class="main"><div class="rowline">{tree(mode)}{strings(mode)}</div>{bottom()}</div>'
        status = "Search · Defined Strings"
    elif kind == "defend":
        body = rail("Defend") + f'<div class="main">{defend(mode)}</div>'
        status = "Defend · Open a project to start"
    else:
        raise SystemExit(kind)
    menu = file_menu(mode) if file_open and mode == "before" else ""
    return PAGE.format(
        title=kind, bar=bar(mode, file_open), body=body, status=status, menu=menu, **v
    )


def main() -> None:
    mode = sys.argv[1]
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for kind in ("start", "file", "reverse", "strings", "defend"):
        (out / f"{kind}.html").write_text(render(mode, kind), encoding="utf-8")
        print(out / f"{kind}.html")


if __name__ == "__main__":
    main()
