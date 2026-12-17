"""Leftovers for IDA Pro 9.5+. Manual data links live in the current IDB."""
import csv
import os
import tempfile
import time
import traceback
from typing import NamedTuple

import ida_auto
import ida_bytes as B
import ida_funcs as F
import ida_ida
import ida_idaapi as api
import ida_idp
import ida_kernwin as ui
import ida_name
import ida_nalt
import ida_netnode as NN
import ida_segment as S
import ida_typeinf
import ida_ua
import ida_undo
import ida_xref
import idautils

TITLE = "Leftovers"
FUNCTION, DATA, LOOSE = "Function", "Data", "Loose code"
UNREACHABLE, EMBEDDED, UNDEFINED = "Unreachable code", "Embedded data", "Undefined bytes"
BOUNDARY = "Suspicious function boundaries"
KINDS = (FUNCTION, DATA, LOOSE, UNREACHABLE, EMBEDDED, UNDEFINED, BOUNDARY)
HEADERS = ("Address", "Category", "Segment", "Size", "Name", "Details")
SKIP = (S.SEG_XTRN, S.SEG_GRP, S.SEG_ABSSYM)
NODE = "$ ida_leftovers.manual.v1"
LINK, STOP, CLEAR, PREV = "next", "stop", "clear", "prev"
ACTIONS = {LINK: "Connect to next item", PREV: "Connect to previous item",
           STOP: "Mark as stopper", CLEAR: "Clear mark"}


def data_head(ea):
    if ea == api.BADADDR:
        return False
    flags = B.get_flags(ea)
    return B.is_data(flags) and not B.is_align(flags)


def successor(ea):
    if not data_head(ea):
        return None
    end = B.get_item_end(ea)
    seg = S.getseg(ea)
    if seg and ea < end < seg.end_ea and data_head(end):
        return end
    return None


def predecessor(ea):
    if not data_head(ea):
        return None
    seg = S.getseg(ea)
    if seg is None:
        return None
    head = B.prev_head(ea, seg.start_ea)
    if head != api.BADADDR and B.get_item_end(head) == ea and data_head(head):
        return head
    return None


def struct_type(ea):
    if not B.is_struct(B.get_flags(ea)):
        return ""
    tid = ida_nalt.get_strid(ea)
    if tid == api.BADADDR:
        return ""
    return ida_typeinf.get_tid_name(tid) or ""


def read_marks():
    """Only explicit edits create the node. Index by IDA's mapped node number."""
    result = {}
    if NN.netnode.exist(NODE):
        node = NN.netnode(NODE)
        index = node.altfirst()
        while index != NN.BADNODE:
            result[ida_nalt.node2ea(index)] = node.altval(index)
            index = node.altnext(index)
    return result


def mark_state(ea, value):
    """Classify a stored mark: LINK or STOP when it applies, 'stale' when the
    item itself no longer matches the stored size, 'broken' when a recorded
    link no longer reaches an adjacent data item. None when there is no mark."""
    # Store the source size so a redefinition cannot silently redirect a link.
    if not value:
        return None
    if not data_head(ea) or B.get_item_end(ea) - ea != value >> 1:
        return "stale"
    if value & 1:
        return STOP
    return LINK if successor(ea) is not None else "broken"


def active_mark(ea, value):
    state = mark_state(ea, value)
    return state if state in (LINK, STOP) else None


def broken_link(ea):
    """Why a recorded link at ea no longer reaches an adjacent data item."""
    end = B.get_item_end(ea)
    seg = S.getseg(ea)
    if seg and end < seg.end_ea and not B.is_unknown(B.get_flags(end)):
        if B.is_code(B.get_flags(end)):
            return f"Link points at code at {end:08X}"
        return f"Link points at a non-data item at {end:08X}"
    return "Link has no data item after it"


def set_mark(ea, action):
    if action == CLEAR:
        if not NN.netnode.exist(NODE):
            return False
        return NN.netnode(NODE).altdel_ea(ea)
    if action not in (LINK, STOP) or not data_head(ea):
        return False
    if action == LINK and successor(ea) is None:
        return False
    value = ((B.get_item_end(ea) - ea) << 1) | int(action == STOP)
    return NN.netnode(NODE, 0, True).altset_ea(ea, value)


def struct_items(kind):
    """Yield every data head whose structure type has the given name."""
    for ea in idautils.Heads():
        if B.is_struct(B.get_flags(ea)) and struct_type(ea) == kind:
            yield ea


def mark_targets(ea, action):
    """Expand a link or stopper across existing instances of its source type."""
    items = [ea]
    if action not in (LINK, STOP):
        return items
    kind = struct_type(ea)
    if not kind:
        return items
    marks = read_marks()
    if action == STOP and active_mark(ea, marks.get(ea)) == STOP:
        items.clear()
    for candidate in struct_items(kind):
        if candidate == ea or active_mark(candidate, marks.get(candidate)) == STOP:
            continue
        # A terminator can be the last item in a segment or precede code.
        if action == STOP or successor(candidate) is not None:
            items.append(candidate)
    return items


def mark_label(ea, value):
    state = mark_state(ea, value)
    if state == STOP:
        return "Stopper"
    if state == LINK:
        return f"Connected to {successor(ea):08X}"
    if state == "broken":
        return broken_link(ea)
    return "Inactive mark" if state == "stale" else ""


def edit_mark(ea, action, refresh):
    label = ACTIONS[action]
    source = ea
    if action == PREV:
        source = predecessor(ea)
        if source is None:
            ui.warning("Cannot apply this mark. Connections require adjacent data items in one segment.")
            return
        action = LINK
    items = mark_targets(source, action)
    if not items:
        ui.msg(f"Leftovers  All {struct_type(source)} items are already stoppers\n")
        return
    # Record an undo point first so Ctrl+Z rolls the whole edit back.
    ida_undo.create_undo_point(TITLE, label)
    for item in items:
        if not set_mark(item, action):
            ui.warning("Cannot apply this mark. Connections require adjacent data items in one segment.")
            return
    if action == STOP and len(items) > 1:
        ui.msg(f"Leftovers  Marked {len(items):,} instances of {struct_type(source)} as stoppers\n")
        refresh()
        return
    marks = read_marks()
    ui.msg("\n".join(
        f"Leftovers  {item:08X}  {mark_label(item, marks.get(item)) or 'Mark cleared'}"
        for item in items) + "\n")
    refresh()


def available_actions(ea, marks):
    if data_head(ea):
        current = active_mark(ea, marks.get(ea))
        if current != LINK and successor(ea) is not None:
            yield LINK
        previous = predecessor(ea)
        if previous is not None and active_mark(previous, marks.get(previous)) != LINK:
            yield PREV
        # A local stopper may predate type-wide marking or newly defined items.
        if current != STOP or struct_type(ea):
            yield STOP
    if marks.get(ea):
        yield CLEAR



class Finding(NamedTuple):
    ea: int
    category: str
    segment: str
    size: int
    name: str
    details: str
    is_structure: bool = False


def referenced(start, end, owner=None):
    """Yield during large arrays. Return True on the first qualifying xref."""
    for ea in range(start, end):
        if ea != start and (ea - start) % 512 == 0:
            yield
        if B.get_flags(ea) & B.FF_REF:
            for x in idautils.XrefsTo(ea, ida_xref.XREF_NOFLOW):
                if owner is None or not F.function_contains(owner, x.frm):
                    return True
    return False


def unused_function(ea):
    # Exhaust Chunks before yielding to release the SDK's function lock.
    chunks = list(idautils.Chunks(ea))
    for start, end in chunks:
        if (yield from referenced(start, end, ea)):
            return False
    return True


def owner_name(owner):
    return ida_name.get_ea_name(owner) or f"{owner:08X}"


def boundary_details(ea, flags, segment_start):
    """Look for a split in a continuous instruction stream at a function entry."""
    if not B.is_flow(flags) or ea == segment_start:
        return None
    prev = B.prev_head(ea, segment_start)
    if (prev == api.BADADDR or not B.is_code(B.get_flags(prev))
            or B.get_item_end(prev) != ea or F.function_contains(ea, prev)):
        return None
    source = F.get_func_start(prev)
    if source == api.BADADDR or F.is_function_tail(prev):
        return None
    # A caller or pointer to the entry is evidence of an independent routine.
    # A branch into the body does not establish a separate entry at ea.
    if any(not F.function_contains(ea, x.frm)
           for x in idautils.XrefsTo(ea, ida_xref.XREF_NOFLOW)):
        return None
    reason = f"Fall-through from {owner_name(source)} at {prev:X}"
    for x in idautils.XrefsFrom(prev, ida_xref.XREF_NOFLOW):
        if (x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)
                and x.to != ea and F.get_fchunk_start(x.to) == ea):
            reason += f"  ·  branch to {x.to:X}"
            break
    return reason


def has_entry_ref(ea, flags):
    # Jump-table offsets and branches from loose code can enter mid-function.
    # Ordinary data reads of instruction bytes are not execution paths.
    if flags & B.FF_REF:
        for x in idautils.XrefsTo(ea, ida_xref.XREF_NOFLOW):
            if x.iscode:
                if F.get_func_start(x.frm) == api.BADADDR:
                    return True
            elif x.type == ida_xref.dr_O:
                return True
    return False


def flow_details(ea, chunk):
    details = f"No IDA path in {owner_name(F.get_func_start(ea))}"
    prev = B.prev_head(ea, chunk)
    if prev == api.BADADDR or B.get_item_end(prev) != ea or not B.is_code(B.get_flags(prev)):
        return details
    mnemonic = (ida_ua.print_insn_mnem(prev) or "").upper()
    if mnemonic not in ("RTS", "RTL"):
        return details
    # 65C816 code can push a continuation minus one before an indirect call.
    # This is evidence for review, never a reason to synthesize a flow edge.
    insn = ida_ua.insn_t()
    for _ in range(12):
        cursor = B.prev_head(prev, chunk)
        if (cursor == api.BADADDR or B.get_item_end(cursor) != prev
                or not B.is_code(B.get_flags(cursor)) or not B.is_flow(B.get_flags(prev))):
            break
        op = (ida_ua.print_insn_mnem(cursor) or "").upper().split(".")[0]
        if (op == "PEA" and ida_ua.decode_insn(insn, cursor)
                and (insn.ops[0].value & 0xFFFF) == ((ea - 1) & 0xFFFF)):
            return f"Possible stacked return after {mnemonic}  ·  {owner_name(F.get_func_start(ea))}"
        prev = cursor
    return f"{details}  ·  after {mnemonic}"


class Scan:
    def __init__(self):
        self.rows = []
        self.marks = read_marks()
        self.targets = {ea + (v >> 1) for ea, v in self.marks.items() if active_mark(ea, v) == LINK}
        self.segment = ""
        self.struct_names = {}
        self.pending = set()
        self.roots = []
        self.entries = {ida_ida.inf_get_start_ea()}
        self.entries.update(ea for _, _, ea, _ in idautils.Entries())

    def structure_name(self, ea):
        # IDA can store the structure ID without attaching a tinfo_t.
        tid = ida_nalt.get_strid(ea)
        if tid == api.BADADDR:
            return ""
        if tid not in self.struct_names:
            self.struct_names[tid] = ida_typeinf.get_tid_name(tid) or ""
        return self.struct_names[tid]

    def add(self, ea, category, size, details=""):
        flags = B.get_flags(ea)
        name = ida_name.get_ea_name(ea, ida_name.GN_LOCAL) or ""
        is_structure = category in (DATA, EMBEDDED) and B.is_struct(flags)
        if is_structure:
            details = "  ·  ".join(filter(None, (f"Structure  {self.structure_name(ea)}".rstrip(), details)))
            if not B.is_loaded(ea):
                details += " (uninitialized)"
        if ea in self.marks:
            details = "  ·  ".join(filter(None, (details, mark_label(ea, self.marks[ea]))))
        if ea in self.entries:
            details = ("Entry  " + details).strip()
        self.rows.append(Finding(ea, category, self.segment, size, name, details, is_structure))

    def gap(self, ea, stop):
        """Split the space between IDA item heads at holes and chunk boundaries."""
        while ea < stop:
            if not B.is_loaded(ea):
                ea = B.next_inited(ea, stop)
                if ea >= stop:
                    return
            if not B.is_unknown(B.get_flags(ea)):
                ea = max(ea + 1, B.get_item_end(ea))
                continue
            chunk = F.fchunk_info_t()
            inside = F.get_fchunk_info(chunk, ea)
            boundary = chunk.end_ea if inside else F.get_next_fchunk_ea(ea)
            limit = B.calc_max_item_end(ea, B.ITEM_END_INITED | B.ITEM_END_NAME | B.ITEM_END_XREF)
            end = max(ea + 1, min(stop, boundary, limit))
            preview = " ".join(f"{B.get_wide_byte(i):02X}" for i in range(ea, min(end, ea + 8)))
            if end - ea > 8:
                preview += " …"
            if inside:
                self.add(ea, EMBEDDED, end - ea,
                         f"Undefined in {owner_name(F.get_func_start(ea))}  ·  {preview}")
            else:
                self.add(ea, UNDEFINED, end - ea, preview)
            ea = end
            yield

    def find_unreachable(self):
        # Use a common worklist so a shared tail reached from any parent is live.
        # IDA supplies fall-through, call, branch and resolved switch edges.
        self.segment = "control flow"
        while self.roots:
            for _ in range(256):
                if not self.roots:
                    break
                ea = self.roots.pop()
                if ea not in self.pending:
                    continue
                self.pending.remove(ea)
                for target in idautils.CodeRefsFrom(ea, True):
                    if target in self.pending:
                        self.roots.append(target)
            yield

        previous_end = previous_chunk = None
        for i, ea in enumerate(sorted(self.pending)):
            if i % 128 == 0:
                yield
            chunk = F.get_fchunk_start(ea)
            end = B.get_item_end(ea)
            if ea == previous_end and chunk == previous_chunk and not B.has_any_name(B.get_flags(ea)):
                row = self.rows[-1]
                self.rows[-1] = row._replace(size=end - row.ea)
            else:
                self.segment = S.get_segment_name(ea)
                self.add(ea, UNREACHABLE, end - ea, flow_details(ea, chunk))
            previous_end, previous_chunk = end, chunk
        self.pending.clear()

    def run(self):
        for start in list(idautils.Segments()):
            seg = S.getseg(start)
            if seg is None or seg.type in SKIP:
                continue
            stop = seg.end_ea
            # A RAM segment can have named data items but no stored bytes.
            # Sparse ROM banks may have a hole at the beginning.
            if not B.is_loaded(start) and B.next_inited(start, stop) >= stop:
                continue
            self.segment = S.get_segm_name(seg)
            del seg
            loose_end = None
            cursor = start
            for i, ea in enumerate(idautils.Heads(start, stop)):
                if i % 128 == 0:
                    yield
                if cursor < ea:
                    yield from self.gap(cursor, ea)
                cursor = B.get_item_end(ea)
                flags = B.get_flags(ea)
                if B.is_code(flags):
                    owner = F.get_func_start(ea)
                    if owner == api.BADADDR:
                        end = cursor
                        if loose_end == ea and not B.has_any_name(flags):
                            row = self.rows[-1]
                            self.rows[-1] = row._replace(size=end - row.ea)
                        else:
                            self.add(ea, LOOSE, end - ea, "Outside functions")
                        loose_end = end
                    else:
                        self.pending.add(ea)
                        if (owner == ea or ea in self.entries or has_entry_ref(ea, flags)
                                or (ea == loose_end and B.is_flow(flags))):
                            self.roots.append(ea)
                        if owner == ea:
                            reason = None if ea in self.entries else boundary_details(ea, flags, start)
                            if reason:
                                self.add(ea, BOUNDARY, F.calc_func_size_ea(ea), reason)
                            elif (yield from unused_function(ea)):
                                ff = F.get_func_flags(ea)
                                kind = "Library" if ff & F.FUNC_LIB else "Thunk" if ff & F.FUNC_THUNK else ""
                                self.add(ea, FUNCTION, F.calc_func_size_ea(ea), kind)
                elif B.is_data(flags) and not B.is_align(flags):
                    owner = F.get_func_start(ea)
                    used = ea in self.targets or (yield from referenced(ea, cursor))
                    kind = "String" if B.is_strlit(flags) else "Uninitialized" if not B.is_loaded(ea) else ""
                    if owner != api.BADADDR:
                        state = "Referenced" if used else "Unreferenced"
                        details = f"{state} in {owner_name(owner)}"
                        self.add(ea, EMBEDDED, cursor - ea, f"{kind}  ·  {details}" if kind else details)
                    elif not used:
                        self.add(ea, DATA, cursor - ea, kind)
            if cursor < stop:
                yield from self.gap(cursor, stop)
        yield from self.find_unreachable()
        self.rows.sort(key=lambda row: row.ea)


def export_csv(path, rows):
    # Commit only a complete file. Escape spreadsheet formulas in IDB text.
    def safe(value):
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value

    tmp = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8-sig", newline="",
                                      dir=os.path.dirname(os.path.abspath(path)), delete=False)
    try:
        with tmp:
            writer = csv.writer(tmp)
            writer.writerow(HEADERS)
            for row in rows:
                writer.writerow([f"0x{row.ea:08X}", *map(safe, row[1:len(HEADERS)])])
        os.replace(tmp.name, path)
    except Exception:
        os.unlink(tmp.name)
        raise


class DatabaseHooks(ida_idp.IDB_Hooks):
    def mark(self, *args):
        self.dirty = True

    func_added = func_updated = func_deleted = mark
    set_function_start = set_function_end = func_tail_appended = func_tail_deleted = mark
    make_code = make_data = destroyed_items = renamed = byte_patched = mark
    ti_changed = op_ti_changed = local_types_changed = local_type_renamed = mark
    segm_added = segm_deleted = segm_moved = segm_name_changed = mark


class ReferenceHooks(ida_idp.IDP_Hooks):
    def mark(self, *args):
        self.dirty = True
        return 0

    ev_add_cref = ev_del_cref = ev_add_dref = ev_del_dref = ev_ending_undo = mark


def create_panel(parent):
    # Lazy Qt import keeps the scanner usable in headless IDAPython.
    from PySide6 import QtCore as C, QtGui as G, QtWidgets as W
    Qt = C.Qt

    class Model(C.QAbstractTableModel):
        def __init__(self, owner):
            super().__init__(owner)
            self.rows = []
            self.order = (0, False)
            self.palette_key = None

        def brushes(self, kind):
            palette = self.parent().palette()
            key = palette.cacheKey()
            if self.palette_key != key:
                dark = palette.base().color().lightness() < 128
                colors = ("#80BDFF", "#68D9AE", "#FFB873", "#FF959D", "#D1ABFF", "#77D6E4",
                          "#F6D365") if dark else (
                    "#165A9E", "#096848", "#974400", "#B32638", "#763BA3", "#006779", "#806200")
                self.colors = {}
                for category, color in zip(KINDS, colors):
                    accent = G.QColor(color)
                    tint = G.QColor(color)
                    tint.setAlpha(30 if dark else 21)
                    self.colors[category] = G.QBrush(accent), G.QBrush(tint)
                self.palette_key = key
            return self.colors[kind]

        def rowCount(self, index=C.QModelIndex()):
            return 0 if index.isValid() else len(self.rows)

        def columnCount(self, index=C.QModelIndex()):
            return len(HEADERS)

        def headerData(self, section, orientation, role):
            if orientation == Qt.Horizontal and role == Qt.DisplayRole:
                return HEADERS[section]

        def data(self, index, role):
            if not index.isValid():
                return
            row = self.rows[index.row()]
            if role == Qt.ToolTipRole and index.column() in (1, 4, 5):
                return row[index.column()] or None
            if role == Qt.BackgroundRole:
                return self.brushes(row.category)[1]
            if role == Qt.ForegroundRole and index.column() == 1:
                return self.brushes(row.category)[0]
            if role == Qt.DisplayRole:
                value = row[index.column()]
                return f"{value:08X}" if index.column() == 0 else str(value)

        def sort(self, column, order):
            self.order = (max(0, column), order == Qt.DescendingOrder)
            self.replace(self.rows)

        def replace(self, rows):
            column, reverse = self.order
            self.beginResetModel()
            self.rows = sorted(rows, key=lambda row: row[column], reverse=reverse)
            self.endResetModel()

    class Panel(W.QWidget):
        def __init__(self):
            super().__init__(parent)
            self.rows = []
            self.work = None
            self.scan = None
            self.revision = None
            self.hooks = [DatabaseHooks(), ReferenceHooks()]
            self.category = W.QComboBox(self)
            self.category.setSizeAdjustPolicy(W.QComboBox.AdjustToContents)
            metrics = self.category.fontMetrics()
            self.category.setMinimumWidth(metrics.horizontalAdvance(BOUNDARY + " (9999)") + 36)
            self.category.addItems(["All categories", *KINDS])
            self.segment = W.QComboBox(self)
            self.segment.addItem("All segments")
            self.search = W.QLineEdit(self)
            self.search.setClearButtonEnabled(True)
            self.search.setPlaceholderText("Find name, hex address or details")
            self.live = W.QCheckBox("Live", self)
            self.live.setChecked(True)
            self.hide = W.QCheckBox("Hide entries", self)
            self.hide.setToolTip("Hide items starting at IDA entry points and the program start")
            self.hide_structs = W.QCheckBox("Hide structures", self)
            self.hide_structs.setToolTip("Exclude defined structure items from the list and CSV")
            self.hide_unused = W.QCheckBox("Hide unused_", self)
            self.hide_unused.setChecked(True)
            self.hide_unused.setToolTip("Exclude names starting with unused_ from the list and CSV (case-insensitive)")
            marks_button = W.QPushButton("Marks…", self)
            self.mark_count = W.QLabel(self)
            rescan = W.QPushButton("Rescan", self)
            save = W.QPushButton("Export CSV", self)
            self.stats = W.QLabel(self)
            self.status = W.QLabel("Waiting for analysis", self)
            self.table = W.QTableView(self)
            self.model = Model(self.table)
            self.table.setModel(self.model)
            self.table.setSelectionBehavior(W.QAbstractItemView.SelectRows)
            self.table.setSelectionMode(W.QAbstractItemView.SingleSelection)
            self.table.verticalHeader().hide()
            self.table.horizontalHeader().setStretchLastSection(True)
            self.table.setAlternatingRowColors(False)
            self.table.horizontalHeader().moveSection(4, 1)
            self.table.setColumnWidth(1, self.table.fontMetrics().horizontalAdvance(BOUNDARY) + 22)
            self.table.setColumnWidth(4, 220)
            self.table.setSortingEnabled(True)
            self.table.sortByColumn(0, Qt.AscendingOrder)
            layout = W.QVBoxLayout(self)

            def bar(*items):
                line = W.QHBoxLayout()
                for item in items:
                    if item is None:
                        line.addStretch()
                    else:
                        line.addWidget(item)
                layout.addLayout(line)

            bar(self.category, self.segment, self.search)
            bar(self.live, self.hide, self.hide_structs, self.hide_unused, None, marks_button, rescan, save)
            layout.addWidget(self.table, 1)
            self.mark_buttons = {}
            for key in (PREV, LINK, STOP, CLEAR):
                button = W.QPushButton(ACTIONS[key], self)
                button.setEnabled(False)
                button.clicked.connect(lambda checked=False, k=key: self.apply_mark(k))
                self.mark_buttons[key] = button
            bar(*self.mark_buttons.values(), None)
            bar(self.stats, None, self.mark_count, self.status)
            self.timer = C.QTimer(self)
            self.timer.timeout.connect(self.tick)
            self.debounce = C.QTimer(self)
            self.debounce.setSingleShot(True)
            self.debounce.timeout.connect(self.apply)
            self.search.textChanged.connect(lambda _: self.debounce.start(160))
            self.category.currentIndexChanged.connect(self.apply)
            self.segment.currentIndexChanged.connect(self.apply)
            self.hide.toggled.connect(self.apply)
            self.hide_structs.toggled.connect(self.apply)
            self.hide_unused.toggled.connect(self.apply)
            marks_button.clicked.connect(self.show_marks)
            self.table.setContextMenuPolicy(Qt.CustomContextMenu)
            self.table.customContextMenuRequested.connect(self.mark_menu)
            self.table.selectionModel().selectionChanged.connect(self.update_mark_buttons)
            self.model.modelReset.connect(self.update_mark_buttons)
            self.live.toggled.connect(self.toggle)
            self.table.activated.connect(self.jump)
            rescan.clicked.connect(self.restart)
            save.clicked.connect(self.save)
            for hook in self.hooks:
                hook.dirty = True
                hook.hook()
            self.timer.start(1)

        def mark_options(self):
            selected = self.table.selectionModel().selectedRows()
            if not selected:
                return None, {}
            row = self.model.rows[selected[0].row()]
            if row.category not in (DATA, EMBEDDED) or not data_head(row.ea):
                return None, {}
            ea = row.ea
            # Only these two marks affect the menu, even in a large database.
            previous = predecessor(ea)
            marks = {}
            if NN.netnode.exist(NODE):
                node = NN.netnode(NODE)
                for addr in (ea, previous):
                    if addr is not None:
                        marks[addr] = node.altval_ea(addr)
            options = {}
            for key in available_actions(ea, marks):
                label = ACTIONS[key]
                if key == LINK:
                    label += f"  →  {successor(ea):08X}"
                elif key == PREV:
                    label += f"  ←  {previous:08X}"
                elif key == STOP and struct_type(ea):
                    label += f"  (all {struct_type(ea)} items)"
                options[key] = label
            return ea, options

        def update_mark_buttons(self):
            ea, options = self.mark_options()
            for key, button in self.mark_buttons.items():
                button.setEnabled(key in options)
                tip = options.get(key, "")
                if tip and key in (LINK, PREV):
                    kind = struct_type(predecessor(ea) if key == PREV else ea)
                    if kind:
                        tip += f"\nAlso links eligible {kind} items across segments."
                button.setToolTip(tip)

        def apply_mark(self, key, expected=None):
            ea, options = self.mark_options()
            if key in options and (expected is None or expected == ea):
                edit_mark(ea, key, self.restart)

        def mark_menu(self, pos):
            index = self.table.indexAt(pos)
            if not index.isValid():
                return
            self.table.selectRow(index.row())
            ea, options = self.mark_options()
            menu = W.QMenu(self)
            for key, label in options.items():
                action = menu.addAction(label)
                action.triggered.connect(lambda checked=False, k=key: self.apply_mark(k, ea))
            if not menu.isEmpty():
                menu.aboutToHide.connect(menu.deleteLater)
                menu.popup(self.table.viewport().mapToGlobal(pos))
            else:
                menu.deleteLater()

        def show_marks(self):
            dialog = W.QDialog(self)
            dialog.setWindowTitle("Leftovers marks")
            dialog.resize(870, 440)
            layout = W.QVBoxLayout(dialog)
            filters = W.QHBoxLayout()
            layout.addLayout(filters)
            types = W.QComboBox()
            states = W.QComboBox()
            states.addItem("All marks")
            for key, label in ((LINK, "Links"), (STOP, "Stoppers"),
                               ("broken", "Broken links"), ("stale", "Inactive marks")):
                states.addItem(label, key)
            select = W.QPushButton("Select all shown")
            filters.addWidget(types, 1)
            filters.addWidget(states)
            filters.addWidget(select)
            table = W.QTableWidget(0, 4)
            table.setHorizontalHeaderLabels(["Address", "Name", "Mark", "Structure type"])
            table.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
            table.setSelectionBehavior(W.QAbstractItemView.SelectRows)
            table.setSelectionMode(W.QAbstractItemView.ExtendedSelection)
            table.verticalHeader().hide()
            table.setColumnWidth(1, 150)
            table.setColumnWidth(2, 275)
            table.horizontalHeader().moveSection(3, 2)
            table.setColumnWidth(3, 225)
            table.horizontalHeader().setStretchLastSection(True)
            table.setSortingEnabled(True)
            table.sortByColumn(0, Qt.AscendingOrder)
            layout.addWidget(table)
            summary = W.QLabel()
            layout.addWidget(summary)
            buttons = W.QDialogButtonBox(W.QDialogButtonBox.Close)
            edits = {}
            for key in (PREV, LINK, STOP, CLEAR):
                label = "Clear selected" if key == CLEAR else ACTIONS[key]
                button = buttons.addButton(label, W.QDialogButtonBox.ActionRole)
                button.clicked.connect(lambda checked=False, k=key: apply_edit(k))
                edits[key] = button
            layout.addWidget(buttons)
            marks = {}
            kinds = {}

            def address(row):
                return table.item(row, 0).data(Qt.UserRole)

            def selected():
                return [address(i.row()) for i in table.selectionModel().selectedRows()]

            def update_buttons():
                rows = selected()
                summary.setText(f"{len(rows):,} selected  ·  {table.rowCount():,} of "
                                f"{len(marks):,} shown  ·  Double-click a row to jump")
                select.setEnabled(table.rowCount() > 0)
                edits[CLEAR].setEnabled(bool(rows))
                for key, valid in ((LINK, successor), (STOP, data_head)):
                    edits[key].setEnabled(bool(rows) and all(
                        valid(ea) for ea in rows) and any(
                        active_mark(ea, marks[ea]) != key for ea in rows))
                prev = predecessor(rows[0]) if len(rows) == 1 else None
                edits[PREV].setEnabled(prev is not None and active_mark(prev, marks.get(prev)) != LINK)
                edits[PREV].setToolTip("" if prev is None else f"Replace the mark at {prev:08X}")

            def filter_rows():
                kind, state = types.currentData(), states.currentData()
                with C.QSignalBlocker(table):
                    table.setSortingEnabled(False)
                    table.setRowCount(0)
                    for ea, value in sorted(marks.items()):
                        if kind is not None and kinds[ea] != kind:
                            continue
                        if state and mark_state(ea, value) != state:
                            continue
                        row = table.rowCount()
                        table.insertRow(row)
                        name = ida_name.get_ea_name(ea, ida_name.GN_LOCAL) or ""
                        for col, text in enumerate((f"{ea:08X}", name, mark_label(ea, value), kinds[ea])):
                            cell = W.QTableWidgetItem(text)
                            if col == 0:
                                cell.setData(Qt.UserRole, ea)
                            table.setItem(row, col, cell)
                    table.setSortingEnabled(True)
                update_buttons()

            def populate():
                marks.clear()
                marks.update(read_marks())
                kinds.clear()
                kinds.update((ea, struct_type(ea) if data_head(ea) else "") for ea in marks)
                kind = types.currentData()
                with C.QSignalBlocker(types):
                    types.clear()
                    types.addItem("All structure types")
                    for name in sorted(set(kinds.values())):
                        types.addItem(name or "No structure type", name)
                    if kind is not None:
                        types.setCurrentIndex(max(0, types.findData(kind)))
                filter_rows()

            def apply_edit(key):
                items = selected()
                if not items or not edits[key].isEnabled():
                    return
                # Only change the selected sources. PREV explicitly edits the neighbor.
                action = key
                if key == PREV:
                    items = [predecessor(items[0])]
                    action = LINK
                ida_undo.create_undo_point(TITLE, ACTIONS[key])
                for ea in items:
                    if not set_mark(ea, action):
                        ui.warning(f"Could not update mark at {ea:X}")
                        break
                populate()
                self.restart()

            def menu_at(pos):
                index = table.indexAt(pos)
                if not index.isValid():
                    return
                if not table.selectionModel().isSelected(index):
                    table.selectRow(index.row())
                menu = W.QMenu(table)
                kind = kinds[address(index.row())]
                if kind:
                    def select_type():
                        types.setCurrentIndex(types.findData(kind))
                        table.selectAll()
                    menu.addAction(f"Select {kind} in current filter", select_type)
                    menu.addSeparator()
                for key, button in edits.items():
                    if button.isEnabled():
                        label = button.text()
                        if key == PREV:
                            label += f"  ←  {predecessor(address(index.row())):08X}"
                        menu.addAction(label, button.click)
                menu.aboutToHide.connect(menu.deleteLater)
                menu.popup(table.viewport().mapToGlobal(pos))

            def jump(row, column):
                ea = address(row)
                dialog.accept()
                ui.jumpto(ea)

            table.setContextMenuPolicy(Qt.CustomContextMenu)
            table.customContextMenuRequested.connect(menu_at)
            table.itemSelectionChanged.connect(update_buttons)
            table.cellDoubleClicked.connect(jump)
            types.currentIndexChanged.connect(filter_rows)
            states.currentIndexChanged.connect(filter_rows)
            select.clicked.connect(table.selectAll)
            buttons.rejected.connect(dialog.reject)
            populate()
            dialog.exec()
            dialog.deleteLater()


        def shutdown(self):
            self.timer.stop()
            self.debounce.stop()
            self.work = self.scan = None
            for hook in self.hooks:
                hook.unhook()
            self.hooks.clear()

        def jump(self, index):
            if index.isValid():
                ui.jumpto(self.model.rows[index.row()].ea)

        def toggle(self, enabled):
            self.timer.stop()
            self.work = self.scan = None
            if enabled:
                self.restart()
            else:
                self.status.setText("Paused")

        def restart(self):
            self.update_mark_buttons()
            self.hooks[0].dirty = True
            self.timer.start(1)

        def changed(self):
            return (any(h.dirty for h in self.hooks)
                    or self.revision != ida_ida.inf_get_database_change_count())

        def tick(self):
            try:
                if not self.work and not self.changed():
                    return
                if not ida_auto.auto_is_ok():
                    self.status.setText("Waiting for analysis")
                    self.timer.start(400)
                    return
                if self.changed():
                    for hook in self.hooks:
                        hook.dirty = False
                    self.revision = ida_ida.inf_get_database_change_count()
                    self.scan = Scan()
                    self.work = self.scan.run()
                    self.timer.start(10)
                deadline = time.perf_counter() + 0.008
                while time.perf_counter() < deadline:
                    if next(self.work, False) is False:
                        if not self.changed():
                            self.finish()
                        return
                self.status.setText(f"Scanning {self.scan.segment}  ·  {len(self.scan.rows):,} found")
            except Exception:
                traceback.print_exc()
                self.timer.stop()
                self.work = self.scan = None
                self.status.setText("Scan failed — see Output and rescan")

        def finish(self):
            self.rows = self.scan.rows
            count = len(self.scan.marks)
            self.mark_count.setText("1 mark" if count == 1 else f"{count} marks" if count else "")
            self.work = self.scan = None
            self.timer.stop()
            if self.live.isChecked():
                self.timer.start(500)
            self.status.setText("Up to date" if self.live.isChecked() else "Paused")
            previous = self.segment.currentText()
            with C.QSignalBlocker(self.segment):
                self.segment.clear()
                self.segment.addItem("All segments")
                self.segment.addItems(sorted({r.segment for r in self.rows}))
                self.segment.setCurrentIndex(max(0, self.segment.findText(previous)))
            for i, kind in enumerate(KINDS, 1):
                count = sum(r.category == kind for r in self.rows)
                self.category.setItemText(i, f"{kind} ({count:,})")
            self.apply()

        def apply(self):
            index = self.table.currentIndex()
            selected = self.model.rows[index.row()].ea if index.isValid() else None
            kind = (None, *KINDS)[self.category.currentIndex()]
            seg = self.segment.currentText() if self.segment.currentIndex() > 0 else None
            query = self.search.text().strip().casefold()
            hide = self.hide.isChecked()
            hide_structs = self.hide_structs.isChecked()
            hide_unused = self.hide_unused.isChecked()
            self.model.replace(
                r for r in self.rows if (not kind or r.category == kind)
                and (not seg or r.segment == seg)
                and (not hide or not r.details.startswith("Entry"))
                and (not hide_structs or not r.is_structure)
                and (not hide_unused or not r.name.casefold().startswith("unused_"))
                and (not query or query in f"{r.ea:08x} {r.name} {r.details}".casefold()))
            if selected is not None:
                for i, row in enumerate(self.model.rows):
                    if row.ea == selected:
                        self.table.setCurrentIndex(self.model.index(i, 0))
                        break
            self.stats.setText(f"{len(self.model.rows):,} of {len(self.rows):,} shown")

        def save(self):
            path, _ = W.QFileDialog.getSaveFileName(self, "Export visible findings",
                                                    "leftovers.csv", "CSV (*.csv)")
            if path:
                try:
                    export_csv(path, self.model.rows)
                except OSError as exc:
                    W.QMessageBox.warning(self, "CSV export failed", str(exc))

    return Panel()


class LeftoversForm(ui.PluginForm):
    panel = None

    def OnCreate(self, form):
        from PySide6.QtWidgets import QVBoxLayout
        parent = self.FormToPySideWidget(form)
        self.panel = create_panel(parent)
        layout = parent.layout() or QVBoxLayout(parent)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.panel)

    def OnClose(self, form):
        if self.panel is not None:
            self.panel.shutdown()
            self.panel = None


class MarkHandler(ui.action_handler_t):
    def __init__(self, plugin, action):
        super().__init__()
        self.plugin = plugin
        self.action = action

    def activate(self, ctx):
        ea = B.get_item_head(ctx.cur_ea)
        edit_mark(ea, self.action, self.plugin.refresh)
        return 1

    def update(self, ctx):
        if ctx.widget_type == ui.BWN_DISASM:
            return ui.AST_ENABLE_FOR_WIDGET
        return ui.AST_DISABLE_FOR_WIDGET


class MarkPopup(ui.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup, ctx=None):
        if ui.get_widget_type(widget) != ui.BWN_DISASM:
            return
        ea = B.get_item_head(ctx.cur_ea if ctx else ui.get_screen_ea())
        for key in available_actions(ea, read_marks()):
            ui.attach_action_to_popup(widget, popup, "leftovers:" + key, "Leftovers/")



class LeftoversPlugin(api.plugin_t):
    flags = 0
    comment = "Monitor unreferenced items and loose code"
    help = "Activate a row to jump to its address"
    wanted_name = TITLE
    wanted_hotkey = "Ctrl-Alt-L"

    def init(self):
        self.form = None
        self.popup = None
        self.actions = []
        if not ui.is_idaq():
            return api.PLUGIN_SKIP
        for key, label in ACTIONS.items():
            name = "leftovers:" + key
            # Mark edits record their own undo point, so the action must not
            # add a second one.
            if ui.register_action(ui.action_desc_t(name, label, MarkHandler(self, key),
                                                   flags=ui.ADF_NO_UNDO)):
                self.actions.append(name)
        self.popup = MarkPopup()
        self.popup.hook()
        return api.PLUGIN_KEEP

    def refresh(self):
        if self.form and self.form.panel is not None:
            self.form.panel.restart()

    def run(self, arg):
        if self.form is None:
            self.form = LeftoversForm()
        return self.form.Show(TITLE)

    def term(self):
        if self.popup:
            self.popup.unhook()
        for name in self.actions:
            ui.unregister_action(name)
        if self.form and self.form.panel is not None:
            self.form.Close(0)
        self.form = None


def PLUGIN_ENTRY():
    return LeftoversPlugin()




