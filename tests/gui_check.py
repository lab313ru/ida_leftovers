"""Run only via the disposable Z80 test procedure in README.md."""
import os
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_kernwin as ui
import ida_nalt
import ida_name
import ida_pro
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref
from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QPalette, QColor
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QMenu,
                               QPushButton, QTableView, QTableWidget)
import ida_netnode
import idautils

phase = 0


def clear_marks():
    try:
        dialog = QApplication.activeModalWidget()
        table = dialog.findChild(QTableWidget)
        assert table.rowCount() == 1 and table.item(0, 2).text() == "Stopper"
        table.selectRow(0)
        next(b for b in dialog.findChildren(QPushButton) if b.text() == "Clear selected").click()
        assert table.rowCount() == 0
        dialog.accept()
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)

def check():
    global phase
    try:
        if phase == 0:
            ida_auto.auto_wait()
            assert os.path.samefile(ida_nalt.get_input_file_path(), os.environ["LEFTOVERS_FIXTURE"])
            assert ida_bytes.get_bytes(0, 12) == bytes.fromhex("00 C9 00 C9 C9 00 01 02 03 04 05 06")
            ida_bytes.del_items(0, 0, 12)
            for ea in range(5):
                assert ida_ua.create_insn(ea) == 1
            assert ida_funcs.add_func(0, 2)
            assert ida_funcs.append_func_tail_ea(0, 4, 5)
            assert ida_xref.add_cref(0, 4, ida_xref.fl_JN | ida_xref.XREF_USER)
            assert ida_bytes.create_byte(5, 4)
            decl = "struct TestCommand { unsigned char opcode; unsigned char args[2]; };"
            assert ida_typeinf.idc_parse_types(decl, ida_typeinf.PT_SIL) == 0
            tid = ida_typeinf.get_named_type_tid("TestCommand")
            assert ida_bytes.create_struct(9, 3, tid)
            assert ida_name.set_name(2, "LooseHandler")
            assert ida_name.set_name(5, "ScriptBytes")
            assert ida_name.set_name(9, "InitialCommand")
            assert ida_segment.add_segm(0, 0x1000, 0x1100, "EMPTY_RAM", "DATA")
            assert ida_bytes.create_byte(0x1080, 1)
            assert not ida_bytes.is_loaded(0x1080)
            assert ida_xref.add_cref(1, 0, ida_xref.fl_JN | ida_xref.XREF_USER)
            ui.process_ui_action("Edit/Plugins/Leftovers")
        elif phase == 6:
            ui.process_ui_action("Edit/Plugins/Leftovers")
        else:
            assert ui.find_widget("Leftovers") is not None
            widget = ui.PluginForm.TWidgetToQtPythonWidget(ui.find_widget("Leftovers"))
            table = widget.findChild(QTableView)
            model = table.model()
            rows = [(model.index(i, 0).data(), model.index(i, 1).data(), model.index(i, 3).data())
                    for i in range(model.rowCount())]
            print("LEFTOVERS TEST", phase, rows)
            live = widget.findChildren(QCheckBox)[0]
            if phase == 1:
                assert widget.findChildren(QComboBox)[1].findText("EMPTY_RAM") == -1
                assert rows == [("00000000", "Function", "3"), ("00000002", "Loose code", "2"),
                                ("00000005", "Data", "4"), ("00000009", "Data", "3")]
                assert "TestCommand" in model.index(3, 5).data()
                assert table.horizontalHeader().visualIndex(4) == 1
                assert [model.index(i, 4).data() for i in range(1, 4)] == [
                    "LooseHandler", "ScriptBytes", "InitialCommand"]
                assert ida_name.set_name(9, "FirstCommand")
                hide_structs = next(c for c in widget.findChildren(QCheckBox)
                                    if c.text() == "Hide structures")
                hide_structs.click()
                assert model.rowCount() == 3 and model.index(2, 0).data() == "00000005"
                hide_structs.click()
                assert model.rowCount() == 4
                original = table.palette()
                themes = []
                for base in ("#ffffff", "#202020"):
                    palette = QPalette(original)
                    palette.setColor(QPalette.Base, QColor(base))
                    table.setPalette(palette)
                    labels = [model.index(i, 1).data(Qt.ForegroundRole).color() for i in range(3)]
                    tints = [model.index(i, 0).data(Qt.BackgroundRole).color() for i in range(3)]
                    assert len({c.name() for c in labels}) == 3
                    assert [c.name() for c in labels] == [c.name() for c in tints]
                    assert all(0 < c.alpha() < 60 for c in tints)
                    themes.append(labels)
                assert themes[0] != themes[1]
                table.setPalette(original)
                box = widget.findChildren(QComboBox)[0]
                box.setCurrentIndex(1)
                assert model.rowCount() == 1
                box.setCurrentIndex(0)
                assert ida_xref.add_dref(2, 7, ida_xref.dr_R | ida_xref.XREF_USER)
                assert ida_xref.add_cref(3, 4, ida_xref.fl_JN | ida_xref.XREF_USER)
            elif phase == 2:
                assert [r[0] for r in rows] == ["00000002", "00000009"]
                assert model.index(1, 4).data() == "FirstCommand"
                live.click()
                ida_xref.del_dref(2, 7)
                ida_xref.del_cref(3, 4, False)
            elif phase == 3:
                assert len(rows) == 2
                live.click()
            elif phase == 4:
                assert len(rows) == 4
                assert ida_funcs.add_func(2, 4)
                assert ida_xref.add_dref(9, 0, ida_xref.dr_O | ida_xref.XREF_USER)
            elif phase == 7:
                assert len(rows) == 3
                ida_bytes.put_byte(0x1080, 0)
                assert ida_bytes.is_loaded(0x1080)
            elif phase == 8:
                assert len(rows) == 4 and rows[-1] == ("00001080", "Data", "1")
                assert widget.findChildren(QComboBox)[1].findText("EMPTY_RAM") >= 0
                assert not ida_netnode.netnode.exist("$ ida_leftovers.manual.v1")
                table.customContextMenuRequested.emit(table.visualRect(model.index(1, 0)).center())
                menu = QApplication.activePopupWidget()
                assert isinstance(menu, QMenu)
                next(a for a in menu.actions() if a.text().startswith("Connect to next item")).trigger()
                menu.close()
            elif phase == 9:
                assert [r[0] for r in rows] == ["00000002", "00000005", "00001080"]
                assert not list(idautils.XrefsTo(9))
                assert "Connected to 00000009" in model.index(1, 5).data()
                ui.activate_widget(ui.find_widget("IDA View-A"), True)
                ui.jumpto(5)
            elif phase == 10:
                assert ui.get_screen_ea() == 5
                ui.process_ui_action("leftovers:stop")
            elif phase == 11:
                assert len(rows) == 4 and "Stopper" in model.index(1, 5).data()
                QTimer.singleShot(100, clear_marks)
                next(b for b in widget.findChildren(QPushButton) if b.text() == "Marks…").click()
            elif phase == 12:
                assert len(rows) == 4 and "Stopper" not in model.index(1, 5).data()
                # A return followed by a disconnected pair, a defined item,
                # a hole inside the function and a branch target. One more
                # loaded byte sits just beyond the end of the function.
                for offset, value in enumerate((0xC9, 0, 0xC9, 0x42, 0x55, 0xC9, 0x6B)):
                    ida_bytes.put_byte(0x1000 + offset, value)
                for ea in (0x1000, 0x1001, 0x1002, 0x1005):
                    assert ida_ua.create_insn(ea) == 1
                assert ida_bytes.create_byte(0x1003, 1)
                assert ida_funcs.add_func(0x1000, 0x1006)
                assert ida_xref.add_cref(0x1000, 0x1005, ida_xref.fl_JN | ida_xref.XREF_USER)
                assert ida_xref.add_dref(0x1000, 0x1003, ida_xref.dr_R | ida_xref.XREF_USER)
            elif phase == 13:
                assert [r for r in rows if "00001000" < r[0] < "00001080"] == [
                    ("00001001", "Unreachable code", "2"),
                    ("00001003", "Embedded data", "1"),
                    ("00001004", "Embedded data", "1"),
                    ("00001006", "Undefined bytes", "1")]
                assert ida_xref.add_cref(0x1000, 0x1001, ida_xref.fl_JN | ida_xref.XREF_USER)
            elif phase == 14:
                assert all(r[1] != "Unreachable code" for r in rows)
                assert sum(r[1] == "Embedded data" for r in rows) == 2
                # JR NZ, 1023 falls through into a separate function at 1022.
                for offset, value in enumerate((0x20, 1, 0, 0xC9)):
                    ida_bytes.put_byte(0x1020 + offset, value)
                for ea in (0x1020, 0x1022, 0x1023):
                    assert ida_ua.create_insn(ea)
                assert ida_funcs.add_func(0x1020, 0x1022)
                assert ida_funcs.add_func(0x1022, 0x1024)
            elif phase == 15:
                box = widget.findChildren(QComboBox)[0]
                box.setCurrentIndex(7)
                assert model.rowCount() == 1
                assert model.index(0, 0).data() == "00001022"
                assert model.index(0, 1).data() == "Suspicious function boundaries"
                assert "branch to 1023" in model.index(0, 5).data()
                assert ida_xref.add_dref(5, 0x1022, ida_xref.dr_O | ida_xref.XREF_USER)
            elif phase == 16:
                assert not rows
                widget.findChildren(QComboBox)[0].setCurrentIndex(0)
                assert model.rowCount() > 0
                ui.close_widget(ui.find_widget("Leftovers"), 0)
                print("LEFTOVERS GUI PASS")
                QTimer.singleShot(500, lambda: ida_pro.qexit(0))
                return -1
            else:
                assert len(rows) == 3 and rows[0] == ("00000002", "Function", "2")
                ui.close_widget(ui.find_widget("Leftovers"), 0)
        phase += 1
        return 1100
    except Exception:
        traceback.print_exc()
        QTimer.singleShot(500, lambda: ida_pro.qexit(1))
        return -1


timer = ui.register_timer(500, check)




