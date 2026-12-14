# Leftovers

A single-file IDAPython plugin for IDA Pro 9.5+ with PySide6. Scanning is read-only. Explicit manual marks are saved in the current IDB.

## Install

1. In the IDAPython console run `import ida_diskio; print(ida_diskio.get_user_idadir())`.
2. Create a `plugins` directory there if needed. Copy only `leftovers.py` into it. Avoid installing a DLL under the same name.
3. Restart IDA, open a database and choose **Edit → Plugins → Leftovers** or press **Ctrl+Alt+L**.

The same Python file targets Windows, Linux and macOS with IDA's bundled PySide6. No SDK, compiler, standalone Qt installation or pip packages are needed. Tested on Windows x64 with IDA Professional 9.5.

## Reviewing a ROM

| Category | What a row represents |
| --- | --- |
| Blue · Function | No incoming code or data xref from outside the function to any of its chunks. Internal branches and recursion do not count as external uses. Size includes tails. |
| Green · Data | A defined data item with no incoming manual link or explicit xref anywhere inside it. A pointer to the middle of an array counts. Strings and uninitialized data are included. |
| Orange · Loose code | A contiguous run of defined instructions outside all function chunks, regardless of xrefs. Runs stop at gaps and segment boundaries. |

Colors adapt to the table palette. Each row has a faint tint and a colored category label. IDA's normal selection highlight takes precedence.

* Double-click a row or press Enter to jump. Click column headers to sort. Size is decimal in IDA address units, usually bytes.
* **Name** appears beside the address and includes local, global and IDA-generated labels. Hover to read a long name. A named instruction starts a new loose-code row so its label stays visible.
* Filter by category and segment, or search for a symbol, a hexadecimal address without the 0x prefix, or detail text. **Hide entries** excludes rows starting at a declared entry point or program start.
* Defined structures can still lack incoming references. **Details** shows their structure type, even for unnamed instances. Search by type name or check **Hide structures** to exclude them from the table and CSV.
* **Live** watches database and xref changes while the panel is open. It waits for autoanalysis and scans in short UI-thread slices. The previous complete results stay visible until the next scan finishes. Clear Live to pause. **Rescan** also works while paused.
* **Export CSV** saves the currently displayed results in sort order. Save snapshots before and after a review session to compare progress.
* Segments with no initialized bytes are excluded from scans and the segment filter, even if they contain uninitialized data definitions. Code-only banks and sparse segments with loaded bytes anywhere in the range remain eligible. A stored zero counts as data.
* Unknown bytes, alignment items and external, group and absolute-symbol segments are skipped. The scanner relies on IDA's current definitions and references. Bank switching, computed jumps, interrupt vectors and encoded pointer tables can leave real uses invisible. Treat findings as review candidates.

## Manual data links

Open Leftovers once, then right-click a defined data item in the disassembly and open **Leftovers**. The same actions appear directly on data rows in the Leftovers table. Use the disassembly for items that already have references.

| Action | Effect |
| --- | --- |
| Connect to next item | Count one internal reference to the data item starting exactly at the end of this item. Only the target drops out of the unreferenced data results. |
| Mark as stopper | Record the current item as a terminator. This replaces any outgoing manual connection and preserves incoming references. |
| Clear mark | Remove this item's outgoing link or stopper. IDA xrefs are unchanged. |

For example, at `C00466` choose **Connect to next item** to account for `C0046B`. No connection to `C00470` is implied. To record a `C0` animation terminator or an `FFFF` end word, mark its defined item as a stopper. No values are interpreted automatically. A stopper can still be a leftover if nothing refers to it.

Marks use item heads, so a structure or array counts as one item. Define a terminator as a separate item if you want to mark it separately. Links cannot cross code, gaps, alignment or segment boundaries. Changing the source size deactivates the mark. Restoring the original layout can reactivate it.

**Marks…** lists all marks, even ones hidden from the normal results. Double-click to jump or select one or more rows and choose **Clear selected**. The marks are stored in the private IDA netnode `$ ida_leftovers.manual.v1` and travel with the saved database. The plugin never patches ROM bytes or creates native xrefs. No external rules or configuration files are required. Older presets and settings are ignored.

## Integration test

Run `python tests/run.py "<absolute path to the IDA GUI executable>"` using a standalone Python 3 interpreter and a working IDA installation. The runner launches a separate IDA session with a temporary profile, a synthetic Z80 ROM and an isolated database. It checks scanning, filters, colors, live refresh, manual connections, stoppers and mark removal. The helper edits the synthetic database and exits IDA, so use it only through the runner.
