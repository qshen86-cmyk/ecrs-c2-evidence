"""Round 550: cleaner publication figures using SciencePlots."""
from __future__ import annotations

import csv
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import scienceplots  # noqa: F401  (registers the styles)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'paper' / 'ecrs_roles' / 'figs'
OUT.mkdir(parents=True, exist_ok=True)
plt.style.use(['science', 'no-latex'])

BLUE = '#2b6cb0'
ORANGE = '#c05621'
GREEN = '#2f855a'
GRAY = '#718096'
RED = '#c53030'


def role_figure():
    groups = [
        ('Scanner', BLUE, [
            ('UWF 2025', 1.000, 8), ('CTU-IDSEVAL', 1.000, 4),
            ('CTU-34', 1.000, 3), ('Data4Cyber S1', 1.000, 1),
            ('AIT shaw', 1.000, 1), ('IoT-SFC', 0.900, 10),
            ('CTU-13 s1', 0.983, 58),
        ]),
        ('Flooder', ORANGE, [
            ('CIC-IDS2017', 0.875, 24), ('UWF T1110', 0.813, 4868),
            ('CTU-34', 1.000, 3), ('IoT-SFC', 0.732, 41),
        ]),
        ('Exfil', GREEN, [
            ('UWF 2024', 0.958, 111), ('AIT shaw', 0.974, 2236),
        ]),
    ]
    fig, axes = plt.subplots(
        1, 3, figsize=(7.0, 2.35), sharex=True,
        gridspec_kw={'width_ratios': [6.5, 4, 3]},
        constrained_layout=True)
    for ax, (name, color, items) in zip(axes, groups):
        y = np.arange(len(items))
        vals = np.array([v for _, v, _ in items])
        ax.plot(vals, y, 'o', color=color, ms=4.2, mec='white', mew=0.5)
        for yi, v in zip(y, vals):
            ax.text(v + 0.025, yi, f'{v:.3f}', va='center', fontsize=6.2)
        ax.set_yticks(y)
        ax.set_yticklabels([f'{n} (n={k})' for n, _, k in items],
                           fontsize=6.5)
        ax.set_ylim(-0.7, len(items) - 0.3)
        ax.invert_yaxis()
        ax.set_xlim(0, 1.12)
        ax.set_xticks([0.0, 0.5, 1.0])
        ax.set_title(f'{name} ({len(items)} env.)', loc='left', fontsize=8)
        ax.grid(axis='x', ls=':', lw=0.5, alpha=0.55)
        ax.spines[['top', 'right']].set_visible(False)
    fig.supxlabel('Entity-window recall', fontsize=8)
    for ext in ('pdf', 'png'):
        fig.savefig(OUT / f'fig_role_evidence.{ext}', dpi=300)
    plt.close(fig)


def c2_figure():
    captures = [
        ('8-1', 0.953, BLUE), ('36-1', 0.955, BLUE),
        ('49-1', 0.865, BLUE), ('48-1', 0.711, BLUE),
        ('33-1', 0.000, GRAY), ('39-1', 0.000, RED),
    ]
    benign = [('UWF 10-27', 50.15), ('UWF 11-03', 50.31),
              ('UWF 05-18', 59.60), ('CIDDS window', 30.70),
              ('CIDDS pair', 0.35)]
    fig, axes = plt.subplots(
        1, 2, figsize=(7.0, 2.25),
        gridspec_kw={'width_ratios': [1.25, 1]}, constrained_layout=True)

    ax = axes[0]
    for i, (name, val, color) in enumerate(captures):
        ax.bar(i, val, color=color, width=0.62, alpha=0.9)
        ax.text(i, val + 0.025, f'{val:.3f}', ha='center', fontsize=6.2)
        if name == '33-1':
            ax.text(i, 0.10, '0.944\n@0.5', ha='center', va='bottom',
                    fontsize=5.6, color=GRAY)
    ax.set_xticks(range(len(captures)))
    ax.set_xticklabels(['8-1', '36-1', '49-1', '48-1',
                        '33-1\n(bound.)', '39-1\n(IRCBot)'], fontsize=6.5)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel('C2 window recall @ 0.7')
    ax.set_title('(a) IoT-23 recall', loc='left', fontsize=8)
    ax.grid(axis='y', ls=':', lw=0.5, alpha=0.55)
    ax.spines[['top', 'right']].set_visible(False)

    ax = axes[1]
    for i, (name, val) in enumerate(benign):
        color = GRAY if name == 'CIDDS pair' else ORANGE
        ax.bar(i, val, color=color, width=0.6, alpha=0.9)
        label = f'{val:.2f}%' if name == 'CIDDS pair' else f'{val:.1f}%'
        ax.text(i, val + 1.4, label, ha='center', fontsize=6.2)
    ax.annotate('pair level', xy=(4, 0.35), xytext=(3.6, 11),
                fontsize=6, color=GRAY,
                arrowprops=dict(arrowstyle='->', color=GRAY, lw=0.6))
    ax.axhline(5, color=GRAY, lw=0.7, ls=':', label='5% budget')
    ax.set_xticks(range(len(benign)))
    ax.set_xticklabels([b[0] for b in benign], rotation=18, ha='right',
                       fontsize=6.5)
    ax.set_ylim(0, 68)
    ax.set_ylabel('Benign alert (%)')
    ax.set_title('(b) fixed 0.7: pair vs window', loc='left', fontsize=8)
    ax.grid(axis='y', ls=':', lw=0.5, alpha=0.55)
    ax.legend(frameon=False, fontsize=6, loc='upper right')
    ax.spines[['top', 'right']].set_visible(False)

    for ext in ('pdf', 'png'):
        fig.savefig(OUT / f'fig_c2_boundary.{ext}', dpi=300)
    plt.close(fig)


def partial_figure():
    rows = [
        ('Lab', 1.000, 0.94, 1.00),
        ('UWF scanner', 0.685, 0.574, 1.00),
        ('UWF exfil', 0.084, 0.00, 1.00),
    ]
    fig, ax = plt.subplots(figsize=(3.45, 1.9), constrained_layout=True)
    y = np.arange(len(rows))
    for i, (name, emp, lo, hi) in enumerate(rows):
        ax.hlines(i, lo, hi, color=BLUE, lw=2.2, alpha=0.30)
        ax.plot([lo, hi], [i, i], '|', color=BLUE, ms=7, mew=1.0)
        ax.plot(emp, i, 'o', color=RED, ms=4.5, zorder=3)
        ax.text(hi + 0.025, i, f'{emp:.3f}', va='center', fontsize=7)
    ax.set_yticks(y)
    ax.set_yticklabels([r[0] for r in rows], fontsize=8)
    ax.invert_yaxis()
    ax.tick_params(axis='x', labelsize=8)
    ax.set_xlim(-0.02, 1.15)
    ax.set_xlabel('P(step true | identified)', fontsize=8)
    ax.grid(axis='x', ls=':', lw=0.5, alpha=0.55)
    ax.spines[['top', 'right']].set_visible(False)
    for ext in ('pdf', 'png'):
        fig.savefig(OUT / f'fig_partial_id.{ext}', dpi=300)
    plt.close(fig)


def chain_figure():
    path = ROOT / 'lab' / 'chain_lab_20261205' / 'out' / 'runs' / 'O2' / 'steps.csv'
    rows = list(csv.DictReader(open(path, encoding='utf-8')))
    rows.sort(key=lambda r: float(r['start']))
    t0 = min(float(r['start']) for r in rows)
    fig, ax = plt.subplots(figsize=(7.0, 2.0), constrained_layout=True)
    for i, r in enumerate(rows):
        start = float(r['start']) - t0
        end = float(r['end']) - t0
        width = max(end - start, 0.035)
        color = BLUE if r['technique'] in (
            'recon', 'ssh_brute', 'c2_connect', 'exfil_post') else ORANGE
        ax.barh(i, width, left=start, height=0.52, color=color, alpha=0.85)
        ax.text(start + width + 0.05, i, r['technique'], va='center',
                fontsize=8)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r['step_id'] for r in rows], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel('Time since first step (s)', fontsize=8)
    ax.set_xlim(0, 3.9)
    ax.grid(axis='x', ls=':', lw=0.5, alpha=0.55)
    ax.spines[['top', 'right']].set_visible(False)
    for ext in ('pdf', 'png'):
        fig.savefig(OUT / f'fig_chain_timeline.{ext}', dpi=300)
    plt.close(fig)


if __name__ == '__main__':
    role_figure()
    c2_figure()
    partial_figure()
    chain_figure()
    print('wrote', sorted(p.name for p in OUT.glob('fig_*')))
