# Leftovers

Leftovers is an IDAPython plugin for **IDA Pro 9.5+** that finds unreferenced functions and data, orphaned instructions, gaps in disassembly, and code with no known execution path. It also lets you record how a game reads consecutive data items, such as animation frames or script commands, without adding native IDA cross-references.

![Leftovers filters suspicious function boundaries, searches for C004, and links C0046B from the previous command in Clock Tower](docs/images/leftovers-demo.gif)

*Clock Tower (SNES, Japanese release) in IDA Pro 9.5. [Static overview](docs/images/clock-tower-overview.png) · [Manual links walkthrough](#clock-tower-script-example)*

## Installation

1. Download [leftovers.py](leftovers.py). It is the only file you need.
2. Run the following in IDA's Python console to find your user plugins directory.

   ```python
   import os
   import ida_diskio

   print(os.path.join(ida_diskio.get_user_idadir(), "plugins"))
   ```

3. Create that directory if necessary and copy `leftovers.py` into it.
4. Restart IDA, open a database, and choose **Edit → Plugins → Leftovers** or press **Ctrl+Alt+L**.

The plugin uses IDA's bundled IDAPython and PySide6. It was tested on Windows x64 with IDA Pro 9.5. Linux and macOS are unverified.

## What appears in the list

| Category | When an item appears |
| --- | --- |
| 🔵 Function | No explicit code or data reference enters any function chunk from outside the function. Internal branches and recursive calls do not count. |
| 🟢 Data | A defined item outside functions has no incoming explicit reference or manual link. A reference to any byte in an array or structure counts for the whole item. |
| 🟠 Loose code | IDA has decoded instructions outside every function chunk. Adjacent instructions form one row until a gap, segment boundary, or named instruction starts a new row. |
| 🔴 Unreachable code | Instructions belong to a function but no known execution path reaches them. Details identify the owning function. |
| 🟣 Embedded data | A function chunk contains defined data or loaded, undefined bytes. Defined items show their reference status. Undefined ranges show a hex preview. |
| 🩵 Undefined bytes | Loaded bytes outside functions have no defined item. The row gives the start address, length and up to eight preview bytes. |
| 🟡 Suspicious function boundaries | Execution falls through from an adjacent function into an entry with no explicit external reference. Leftovers excludes declared entry points and fall-through from tail chunks. This category takes precedence over **Function**. |

**A finding is a lead, not proof that the game never uses the item.** Bank switching, computed jumps, and encoded pointers can hide real uses from IDA. Ordinary instruction fall-through does not count as an explicit reference.

Leftovers skips alignment items, external segments, group segments, absolute-symbol segments, and segments with no initialized bytes. In a partially initialized segment, defined but uninitialized items still qualify.

### Reading gaps and control flow

In this *Clock Tower* snapshot, the first two undefined ranges start at `C08DD3` and `C08DDD`. They contain 8 and 18 bytes respectively. These ranges can contain instructions, tables, graphics or padding. Leftovers leaves their interpretation to you.

![Undefined bytes in Clock Tower showing the first two gaps at C08DD3 and C08DDD](docs/images/clock-tower-undefined.png)

Inside a function, the same kind of gap appears under **Embedded data**. The scan respects individual function chunks, including shared tails. Bytes between disjoint chunks are outside the function.

![Embedded data showing undefined ranges and their owning functions in Clock Tower](docs/images/clock-tower-embedded.png)

The reachability check starts at function entries, IDA entry points, known offset targets and incoming code paths from loose instructions. It follows IDA's fall-through, call, branch and resolved switch edges. Even a function with no callers is analyzed from its own entry.

Indirect control transfers can escape this analysis. For example, a 65C816 game can push a return address before transferring control via `RTS` or `RTL`. If Leftovers finds a nearby `PEA` with the expected return value, it labels the finding **Possible stacked return** for review.

For this screenshot, we removed four offset references from a disposable copy of the database to show how Leftovers handles missing return paths. With those references in place, all four ranges disappear from the list.

![Four Clock Tower ranges with no known flow path, all flagged as possible stacked returns](docs/images/clock-tower-unreachable.png)

In *Clock Tower*, the range `C01B0E–C01B1D` lies inside `sub_C01AEA`. IDA shows no incoming flow to `C01B0E`, but `PEA.W $1B0D` at `C01B07` pushes the address one byte before it. A later `RTS` could resume execution at `C01B0E`.

### Suspicious function boundaries

Select **Suspicious function boundaries** to look for places where IDA may have split a routine. In *Clock Tower*, the last instruction of `sub_C128BF` at `C128CE` can fall through to `C128D0` or branch to `C128D6`. Both paths enter the same neighboring function. The branch into its body explains why the ordinary **Function** check misses it.

![Four suspicious function boundaries in Clock Tower with the preceding instruction and branch targets](docs/images/clock-tower-boundaries.png)

Fall-through can be intentional. Check for indirect callers before changing a boundary. Leftovers never merges functions.

## Reviewing results

- **Navigate** by double-clicking a row or pressing **Enter**. Click a column header to sort. Sizes are decimal IDA address units, usually bytes.
- **Filter** by category or segment. Search by name, hexadecimal address without `0x`, or text in **Details**, including structure types. **Hide entries** and **Hide structures** narrow the list further.
- **Hide unused_** is on by default. It hides rows whose **Name** starts with `unused_`, ignoring case. For example, `unused_tiles` and `UNUSED_tiles` are hidden, while `bank_unused_tiles` stays visible. Uncheck it to include those rows in the list and CSV export. The filter leaves analysis, marks, and category totals unchanged.
- **Live** waits for autoanalysis and refreshes the list after database changes. Turn it off to pause updates. **Rescan** works while paused.
- **Export CSV** saves the visible rows in their current sort order.

## Recording manual data links

Some games read a sequence by advancing a pointer. IDA may show a reference only to the first item. You can record each additional step in Leftovers.

Select a defined data item in the results and use the buttons below the table. Hover over a link button to see the adjacent address and whether the edit affects other structures. Unavailable actions are disabled.

![Clock Tower with C0046B selected and the four marking buttons below the results](docs/images/clock-tower-buttons.png)

The same actions are available by right-clicking a row. If the item is absent from the results, right-click it in the disassembly and open the **Leftovers** submenu.

| Action | Effect |
| --- | --- |
| **Connect to next item** | Counts one incoming link to the immediately adjacent data item. The target drops out of the unreferenced data list. Embedded items stay visible with their updated reference status. |
| **Connect to previous item** | Makes the immediately adjacent previous data item link to this one, replacing its outgoing mark. This item then counts as referenced. |
| **Mark as stopper** | Replaces outgoing links with stoppers on all existing items of the same structure type across segments. For plain data, only the current item changes. |
| **Clear mark** | Removes the current item's outgoing link or stopper. |

Each link covers **one step**. Leftovers never infers a terminator from a value such as `C0` or `FFFF`. To mark a terminator inside an array separately, first define it as its own data item in IDA. Links cannot cross code, gaps, alignment, or segment boundaries.

**Both link actions in the results list and disassembly can affect multiple items.** When the source is a structure, Leftovers links every instance of that type with an adjacent data successor across all segments. It preserves stoppers on other instances. Plain data items link one step only. Use [Marks…](#managing-marks) to change individual exceptions.

With **Connect to previous item**, the previous item is the source. In the demo, selecting `C0046B` and clicking **Connect to previous item** links `C00466` to it. Leftovers records 98 links for instances of the structure at `C00466`. Only one match disappears from the filtered list.

If the item after a recorded link stops being data — for example IDA decodes it as code, or it becomes an alignment item — the link no longer applies. The row's **Details** and the **Marks…** dialog then show a warning, such as `Link points at code at 00001091`, instead of the connection. If the linked item itself was redefined, its mark shows as `Inactive mark`. Clear or re-record the mark once the layout is back to data.

### Clock Tower script example

In this *Clock Tower* database, a script in `BANKC0` starts at `C00466`. IDA already has references to that address, so it doesn't appear in Leftovers. Search for `C004` with **Hide structures** unchecked. The first three results are the next three commands in the script. The walkthrough starts with no manual marks on a disposable copy. The four actions below create 1,753 marks across the database because they apply to matching structure types.

![Before linking, the C004 search shows 14 findings, starting with set_state, wait_status, and end](docs/images/clock-tower-before.png)

In IDA's disassembly, right-click each command in order and choose the indicated action from **Leftovers**. The structure names come from this database.

| Address | Structure | Action |
| --- | --- | --- |
| `C00466` | `vm_opcode_18_call` | Connect to next item → `C0046B` |
| `C0046B` | `vm_opcode_17_set_state` | Connect to next item → `C00470` |
| `C00470` | `vm_opcode_1f_wait_status` | Connect to next item → `C00475` |
| `C00475` | `vm_opcode_00_end` | Mark as stopper |

Choosing **Mark as stopper** at `C00475` marks every existing `vm_opcode_00_end` item, even at a segment boundary. Run the action again after defining more instances. Open **Marks…** and filter by structure type to review them or edit individual exceptions.

![Clock Tower marks showing three consecutive links from C00466 through C00475 and a stopper at C00475](docs/images/clock-tower-marks.png)

The same search now shows **11 findings instead of 14**. The three links account for the three commands that disappeared. The stopper records where the script ends. The next finding, `C0047B`, is still visible.

![After linking, the C004 search shows 11 findings starting at C0047B and 1,753 saved marks](docs/images/clock-tower-after.png)

### Managing marks

Open **Marks…** to review saved marks, including those absent from the results. Double-click a row to jump to its address. Filter by the source item's current structure type and by status. **No structure type** includes plain data and marks whose source is no longer data.

To clear links for one type while keeping its stoppers, choose the type, filter to **Links**, click **Select all shown**, check the selected count, then choose **Clear selected**. You can also right-click a structure row to select its type within the current status filter.

![Clock Tower Marks dialog with 98 vm_opcode_18_call links selected out of 1,753 saved marks](docs/images/clock-tower-manage.png)

In this dialog, **Connect to next item**, **Mark as stopper**, and **Clear selected** change only the selected rows. Select one row to use **Connect to previous item**. This changes the adjacent predecessor's outgoing mark, even if it was a stopper. The right-click menu shows its address.

Changing the source item's size deactivates its mark. Restoring the original layout can reactivate it.

Mark edits work with IDA's normal undo: pressing Ctrl+Z or Ctrl+Y reverts or repeats them. A whole same-type resolution is one undo step, and the panel refreshes when the database changes.

Scanning is read-only. Adding or clearing a mark updates the private netnode `$ ida_leftovers.manual.v1` in the current IDB. Save the database to keep your marks. ROM bytes and native IDA cross-references stay unchanged.

## Integration test

From the repository root, run [the test runner](tests/run.py) with a standalone Python 3 interpreter and the path to your IDA GUI executable.

```sh
python tests/run.py "/path/to/ida"
```

The runner launches IDA with a temporary user profile and a synthetic Z80 ROM. It checks detection, filtering, live updates, and manual marks. It also verifies that adding a pointer to a suspicious function entry clears the warning. Run the test through the runner only. The GUI helper edits the test database and exits IDA.
