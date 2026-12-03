# Ghidra layout notes

Date: 2026-11-15.

These notes are the information architecture of Ghidra’s Project window and CodeBrowser. Ghidrust keeps a Material 3 shell (light default, one primary, navigation rail, top app bar, search). It does not copy Ghidra’s menu bar, purple theme, or toolbar of word buttons.

## Sources

Fetched 2026-11-15:

- Student guide, CodeBrowser section: `https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html`
- Same guide in the NSA tree: `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/GhidraDocs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html`
- Default tool geometry: `https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Configurations/Public_Release/src/main/resources/defaultTools/CodeBrowser.tool`
- Code Browser help: `https://www.ghidradocs.com/11.4.3_PUBLIC/help/Base/help/topics/CodeBrowserPlugin/CodeBrowser.htm`
- Symbol Tree help: `https://www.ghidradocs.com/11.4.3_PUBLIC/help/Base/help/topics/SymbolTreePlugin/SymbolTree.htm`
- Front end help: `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/FrontEndPlugin/Ghidra_Front_end.htm`
- Program tree help: `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/ProgramTreePlugin/program_tree.htm`
- Console help: `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/ConsolePlugin/console.html`

## Images

These URLs returned HTTP 200 on 2026-11-15.

| What | URL |
| --- | --- |
| Project window | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/FrontEndPlugin/images/ProjectWindow.png` |
| Project data tree | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/FrontEndPlugin/images/ProjectDataTree.png` |
| Open project dialog | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/FrontEndPlugin/images/OpenProject.png` |
| CodeBrowser (listing, trees, decompiler) | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/CodeBrowserPlugin/images/CodeBrowser.png` |
| Listing with markers | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/CodeBrowserPlugin/images/CodeBrowserWithMarkers.png` |
| Program tree | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/ProgramTreePlugin/images/ViewManager.png` |
| Symbol tree | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/SymbolTreePlugin/images/SymbolTree.png` |
| Console | `https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/ConsolePlugin/images/Console.png` |

The student guide names the default CodeBrowser windows and does not ship a second screenshot set under `GhidraDocs/GhidraClass/Beginner/Images` (that folder only has `GhidraLogo64.png`). The pictures above are the help images those pages point at.

## Project window

The front end is a project manager, not the disassembly tool. The help page and `ProjectWindow.png` show:

- A tool chest of large tool icons (CodeBrowser is one icon). A program opens by dragging it onto a tool, or by opening the tool and using File → Open.
- A project data tree (folders and programs) under the active project. `ProjectDataTree.png` is that tree. The table view is the other way to see the same files.
- No listing and no decompiler in this window.

Ghidrust maps this to the state “project open, no binary”: files in a left dock, a short explanation in the center, rail visible. Recent projects on the empty start window are a name plus a path, which is the same fact the project window shows (project name and location).

## CodeBrowser geometry

`CodeBrowser.tool` is the default layout, not a theme. The root is a vertical split. The header (Entropy, Overview) is present and inactive. Under it, a horizontal split:

- Left column, about 234 px wide, itself split vertically:
  - Program Tree (active)
  - Symbol Tree (active)
  - Data Type Manager under those (active)
- Right column, split vertically:
  - Top: a horizontal split. Listing is the left component and is the focused view. Decompiler is the right component and is active. Bytes, Defined Data, Defined Strings, Equates, Functions, Relocations, and External Programs are inactive tabs in the same stack as the decompiler. They are not all on screen.
  - Bottom of that upper area: Data Type Preview and Disassembled View, both inactive.
  - Bottom of the tool: Console is active. Bookmarks and the other providers in that node are inactive.

The student guide lists the same default set: Program Tree, Symbol Tree, Data Type Manager, Listing, Console, Decompiler. Extra windows live in the Window menu. They are opened one at a time.

## Listing

The Code Browser help describes the listing to the right of the Program Tree. A row is address, bytes, mnemonic, and operands. The view is the whole program unless a Program Tree module or fragment restricts it. The vertical scrollbar moves inside that view.

## Symbol tree

The Symbol Tree help groups symbols as Imports (externals), Exports, Functions, Labels, Classes, and Namespaces. A click navigates the listing. Ghidrust uses those groups. A row jump calls the same address move the listing uses.

## Console

`Console.png` and the console help show a single log pane at the bottom of the tool, not a second page of controls. Ghidrust puts Grok and the Console in that bottom dock. The dock stays short until it is focused. Agent mode is that same dock, expanded.

## What Ghidrust does not copy

- The Ghidra menu bar (File, Edit, Analysis, …). Search (Ctrl+K) is the command list.
- The purple Swing theme and the icon-bar of word buttons.
- A stack of every provider at once. Inactive providers open from Search into the center, then close.
