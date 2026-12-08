"""Local GUI annotator for annotation/samples.csv.

Label-blind by default: the dataset/capture name is hidden unless toggled.
Run from the project root:

    .venv_cuda\\Scripts\\python.exe annotation\\annotate_gui.py

Labels are appended to annotation/labels_user.jsonl; skips to skipped.jsonl.
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / 'samples.csv'
LABELS = ROOT / 'labels_user.jsonl'
SKIPPED = ROOT / 'skipped.jsonl'
ROLES = ['scanner', 'c2', 'infected', 'exfil',
         'victim', 'relay', 'benign', 'unknown']
SHORTCUTS = {str(i + 1): r for i, r in enumerate(ROLES)}


def load_annotated():
    done = set()
    if LABELS.exists():
        for line in LABELS.read_text(encoding='utf-8').splitlines():
            if line.strip():
                done.add(json.loads(line)['sample_id'])
    return done


def load_rows():
    with SAMPLES.open(encoding='utf-8') as fh:
        return list(csv.DictReader(fh))


def hint(row):
    def num(k):
        try:
            return float(row.get(k) or 0)
        except ValueError:
            return 0.0
    ports, peers = num('ports_out'), num('peers_out')
    flows_in, flows_out = num('flows_in'), num('flows_out')
    repeat, ext = num('repeat_max'), num('ext_bytes_out')
    if ports >= 100 or peers >= 100:
        return '模型提示：高扇出（scanner?）'
    if flows_in > 5 * max(flows_out, 1):
        return '模型提示：入向远大于出向（victim?）'
    if ext >= 1_000_000 and peers <= 10:
        return '模型提示：大量出向到少数对端（exfil?）'
    if repeat >= 1000 and peers <= 10:
        return '模型提示：高频重复到少数对端（infected/c2?）'
    return '模型提示：未见明显攻击形态（benign?）'


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('实体角色标注')
        self.geometry('980x720')
        self.rows = load_rows()
        self.done = load_annotated()
        self.pending = [r for r in self.rows if r['sample_id'] not in self.done]
        self.idx = 0
        self.role = tk.StringVar(value='')
        self.conf = tk.StringVar(value='medium')
        self.show_source = tk.BooleanVar(value=False)
        self.build()
        self.bind('<Key>', self.on_key)
        self.load_current()

    def build(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill='x')
        self.progress = ttk.Label(top, text='', font=('Segoe UI', 11, 'bold'))
        self.progress.pack(side='left')
        ttk.Checkbutton(top, text='显示来源', variable=self.show_source,
                        command=self.load_current).pack(side='right')

        body = ttk.Frame(self, padding=8)
        body.pack(fill='both', expand=True)
        self.stats = ttk.Label(body, text='', justify='left',
                               font=('Consolas', 10))
        self.stats.pack(anchor='w')
        self.hint = ttk.Label(body, text='', foreground='#666')
        self.hint.pack(anchor='w', pady=(4, 6))

        ttk.Label(body, text='示例流：').pack(anchor='w')
        self.flows = tk.Text(body, height=9, wrap='word',
                             font=('Consolas', 9), state='disabled')
        self.flows.pack(fill='x', pady=(2, 8))

        ttk.Label(body, text='角色（数字键 1–8 选择）：').pack(anchor='w')
        grid = ttk.Frame(body)
        grid.pack(fill='x', pady=4)
        for i, role in enumerate(ROLES):
            ttk.Radiobutton(grid, text=f'{i + 1}. {role}', value=role,
                            variable=self.role).grid(
                row=i // 4, column=i % 4, sticky='w', padx=6, pady=2)

        conf = ttk.Frame(body)
        conf.pack(fill='x', pady=4)
        ttk.Label(conf, text='置信度：').pack(side='left')
        for c in ('low', 'medium', 'high'):
            ttk.Radiobutton(conf, text=c, value=c,
                            variable=self.conf).pack(side='left', padx=6)

        chain = ttk.Frame(body)
        chain.pack(fill='x', pady=4)
        ttk.Label(chain, text='链编号：').pack(side='left')
        self.chain_id = ttk.Entry(chain, width=18)
        self.chain_id.pack(side='left', padx=4)
        ttk.Label(chain, text='链顺序：').pack(side='left')
        self.chain_order = ttk.Entry(chain, width=6)
        self.chain_order.pack(side='left', padx=4)

        ttk.Label(body, text='理由/备注：').pack(anchor='w')
        self.notes = tk.Text(body, height=3, wrap='word')
        self.notes.pack(fill='x', pady=(2, 8))

        btns = ttk.Frame(body)
        btns.pack(fill='x')
        ttk.Button(btns, text='保存并下一条 (Enter)',
                   command=self.save_next).pack(side='left')
        ttk.Button(btns, text='跳过 (S)', command=self.skip).pack(
            side='left', padx=8)
        ttk.Button(btns, text='退出', command=self.destroy).pack(side='right')

        self.status = ttk.Label(body, text='', foreground='#444')
        self.status.pack(anchor='w', pady=(6, 0))

    def load_current(self):
        total = len(self.rows)
        if self.idx >= len(self.pending):
            self.progress.config(text=f'已完成：{len(self.done)}/{total}')
            self.stats.config(text='没有待标注样本。')
            self.flows.config(state='normal')
            self.flows.delete('1.0', 'end')
            self.flows.insert('end', '')
            self.flows.config(state='disabled')
            return
        row = self.pending[self.idx]
        self.progress.config(
            text=f'进度：{len(self.done)}/{total}（本轮 {self.idx + 1}/'
                 f'{len(self.pending)}）')
        src = row['sample_id'] if self.show_source.get() else row['ip']
        self.stats.config(text=(
            f"实体：{src}\n"
            f"出向 {row['flows_out']} 条 / 入向 {row['flows_in']} 条 | "
            f"对端 {row['peers_out']} / 端口 {row['ports_out']} | "
            f"出 {int(float(row['bytes_out'] or 0)):,}B / "
            f"入 {int(float(row['bytes_in'] or 0)):,}B | "
            f"外部出 {int(float(row['ext_bytes_out'] or 0)):,}B | "
            f"最大重复 {row['repeat_max']}\n"
            f"主要对端：{row['top_dests']}"))
        self.hint.config(text=hint(row))
        self.flows.config(state='normal')
        self.flows.delete('1.0', 'end')
        self.flows.insert('end', row['example_flows'].replace(' || ', '\n'))
        self.flows.config(state='disabled')
        self.role.set('')
        self.conf.set('medium')
        self.chain_id.delete(0, 'end')
        self.chain_order.delete(0, 'end')
        self.notes.delete('1.0', 'end')
        self.status.config(text='')

    def on_key(self, event):
        if event.char in SHORTCUTS:
            self.role.set(SHORTCUTS[event.char])
        elif event.keysym == 'Return':
            self.save_next()
        elif event.char.lower() == 's':
            self.skip()

    def save_next(self):
        if self.idx >= len(self.pending):
            return
        if not self.role.get():
            messagebox.showwarning('未选择角色', '请选择角色或按数字键 1–8。')
            return
        row = self.pending[self.idx]
        rec = {
            'sample_id': row['sample_id'],
            'ip': row['ip'],
            'role': self.role.get(),
            'confidence': self.conf.get(),
            'chain_id': self.chain_id.get().strip(),
            'chain_order': self.chain_order.get().strip(),
            'notes': self.notes.get('1.0', 'end').strip(),
            'annotator': 'user',
            'source': 'gui',
            'ts': dt.datetime.now().isoformat(),
        }
        with LABELS.open('a', encoding='utf-8') as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
        self.done.add(row['sample_id'])
        self.idx += 1
        self.load_current()

    def skip(self):
        if self.idx >= len(self.pending):
            return
        row = self.pending[self.idx]
        with SKIPPED.open('a', encoding='utf-8') as fh:
            fh.write(json.dumps({'sample_id': row['sample_id'],
                                 'ts': dt.datetime.now().isoformat()},
                                ensure_ascii=False) + '\n')
        self.idx += 1
        self.load_current()


if __name__ == '__main__':
    App().mainloop()
