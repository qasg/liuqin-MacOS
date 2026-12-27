#!/usr/bin/env python3
"""Pack a prelinked macOS 27 arm64e XNU fileset, its ADT, trust cache, packed Data seed,
GPU addon and root policies into the LIUQIN03 payload loaded by the liuqin shim.

This is the shim-path counterpart of UniXNU DarwinBoot's Boot(): the firmware loader copies
the root fileset mappings and lets XNU rebase its own chained fixups after entry. The ADT is
patched here, on the host, with the physical addresses of the components placed after the
kernel, so the on-device loader only has to copy segments and enter XNU with boot_args.

Payload header (little endian):
  0x00  char  magic[8] = "LIUQIN03"
  0x08  u32   version = 3
  0x0c  u32   nsegs
  0x10  u64   virt_base       VA base of the mapped kernel window (64 MiB aligned below min segment)
  0x18  u64   entry_va        LC_UNIXTHREAD pc
  0x20  u64   adt_va          VA of the ADT (deviceTreeP)
  0x28  u64   adt_size
  0x30  u64   kernel_end_va   end of highest kernel root mapping (16K aligned)
  0x38  u64   phys_base       physical address of virt_base
  0x40  u64   mem_size        darwinboot-memory-size window
  0x48  u64   boot_args_va    VA of the 16K boot_args slot
  0x50  u64   boot_args_size  always 0x4000
  0x58  u64   used_end_pa     topOfKernelData (physical)
  0x60  char  cmdline[1024]
  0x460 segs[nsegs] { u64 vmaddr, u64 vmsize, u64 file_off, u64 file_size }
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import adt  # noqa: E402

MH_MAGIC_64 = 0xfeedfacf
MH_EXECUTE = 2
MH_FILESET = 12
LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x5
LC_FILESET_ENTRY = 0x80000035
PAGE = 0x1000
ALIGN16K = 0x4000
BLOCK_2M = 0x200000
BLOCK_L2 = 0x2000000      # ARM_TT_L2_SIZE for 16K pages (start.s bootstrap block size)
BLOCK_64M = 0x4000000     # Darwin 24 v2 kernel window virtual-base alignment
HEADER_SIZE = 0x460
BOOT_LINE_LENGTH = 1024
MAGIC = b'LIUQIN03'


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def parse_macho(buf: bytes, header: int = 0) -> dict:
    (magic, cputype, cpusub, ftype, ncmds, sizeofcmds,
     flags, _) = struct.unpack_from('<8I', buf, header)
    assert magic == MH_MAGIC_64, f'not a 64-bit Mach-O at {header:#x}'
    assert cputype == 0x0100000c, f'not arm64: cputype {cputype:#x}'
    segs, filesets = [], []
    entry = None
    off = header + 32
    end = off + sizeofcmds
    assert end <= len(buf), 'load commands exceed file'
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', buf, off)
        assert size >= 8 and size % 8 == 0 and off + size <= end, f'bad load command at {off:#x}'
        if cmd == LC_SEGMENT_64:
            name = buf[off + 8:off + 24].split(b'\0', 1)[0].decode('ascii', 'replace')
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<4Q', buf, off + 24)
            maxprot, initprot, nsects, sflags = struct.unpack_from('<4I', buf, off + 56)
            if vmsize:
                segs.append(dict(name=name, vmaddr=vmaddr, vmsize=vmsize,
                                 fileoff=fileoff, filesize=filesize,
                                 maxprot=maxprot, initprot=initprot))
        elif cmd == LC_UNIXTHREAD:
            flavor, count = struct.unpack_from('<II', buf, off + 8)
            assert flavor == 6 and count == 68, f'unexpected arm thread state {flavor}/{count}'
            entry = struct.unpack_from('<Q', buf, off + 16 + 32 * 8)[0]
        elif cmd == LC_FILESET_ENTRY:
            assert size >= 32
            vmaddr, fileoff = struct.unpack_from('<QQ', buf, off + 8)
            name_off = struct.unpack_from('<I', buf, off + 24)[0]
            assert 32 <= name_off < size, 'bad fileset entry name offset'
            name = buf[off + name_off:off + size].split(b'\0', 1)[0].decode('ascii', 'replace')
            filesets.append(dict(name=name, vmaddr=vmaddr, fileoff=fileoff))
        off += size
    assert off == end, 'load commands do not end at sizeofcmds'
    return dict(cputype=cputype, cpusub=cpusub, ftype=ftype, flags=flags,
                segs=segs, entry=entry, filesets=filesets)


def validate_layout(kernel: dict, buf: bytes) -> None:
    segs = kernel['segs']
    assert segs and kernel['entry'] is not None
    base = min(s['vmaddr'] for s in segs)
    assert base % PAGE == 0, f'kernel virtual base {base:#x} is not page aligned'
    executable = False
    for s in segs:
        assert s['filesize'] <= s['vmsize'], f'{s["name"]}: filesize > vmsize'
        assert s['fileoff'] <= len(buf) and s['filesize'] <= len(buf) - s['fileoff'], f'{s["name"]}: file range'
        if s['vmaddr'] <= kernel['entry'] < s['vmaddr'] + s['filesize'] and (s['initprot'] & 4):
            executable = True
    assert executable, 'entry point is not in an executable segment'
    assert kernel['entry'] & 3 == 0, 'entry point is not 4-byte aligned'
    ordered = sorted(segs, key=lambda s: s['vmaddr'])
    for a, b in zip(ordered, ordered[1:]):
        assert a['vmaddr'] + a['vmsize'] <= b['vmaddr'], f'overlapping segments {a["name"]} and {b["name"]}'
    if kernel['ftype'] == MH_FILESET:
        member = None
        for f in kernel['filesets']:
            if f['name'] == 'com.apple.kernel':
                assert member is None, 'more than one com.apple.kernel fileset entry'
                member = f
        assert member is not None, 'fileset without com.apple.kernel'
        sub = parse_macho(buf, member['fileoff'])
        assert sub['ftype'] == MH_EXECUTE, 'com.apple.kernel is not MH_EXECUTE'
        assert sub['entry'] == kernel['entry'], 'fileset entry differs from com.apple.kernel entry'
        assert sub['flags'] & 0x80000000, 'com.apple.kernel lacks MH_DYLIB_IN_CACHE'
        # Every child mapping must be covered by a root mapping, as DarwinBoot checks.
        for c in sub['segs']:
            covered = False
            for p in segs:
                if (c['vmaddr'] >= p['vmaddr'] and
                        c['vmaddr'] + c['vmsize'] <= p['vmaddr'] + p['vmsize']):
                    covered = True
                    break
            assert covered, f'fileset member segment {c["name"]} is not covered by a root mapping'
    else:
        assert kernel['ftype'] == MH_EXECUTE, f'unexpected Mach-O filetype {kernel["ftype"]}'


def adt_chosen(root: adt.Node) -> adt.Node:
    chosen = [c for c in root.children if c.name == 'chosen']
    assert len(chosen) == 1, 'ADT must have exactly one /chosen'
    return chosen[0]


def set_memory_map(blob: bytes, name: str, pa: int, size: int) -> bytes:
    root, end = adt.parse(blob)
    assert end == len(blob), 'ADT trailing bytes'
    chosen = adt_chosen(root)
    mmap = [c for c in chosen.children if c.name == 'memory-map']
    assert len(mmap) == 1, 'ADT /chosen/memory-map missing'
    found = False
    value = struct.pack('<QQ', pa, size)
    for i, (n, flags, old) in enumerate(mmap[0].props):
        if n == name:
            assert len(old) == 16, f'{name} is not a 16-byte mapping entry'
            mmap[0].props[i] = (n, flags, value)
            found = True
    assert found, f'ADT has no memory-map entry {name}; cannot publish the component'
    out = adt.serialize(root)
    assert len(out) == len(blob), 'ADT size changed while publishing mappings'
    return out


def find_prop(blob: bytes, name: str):
    root, _ = adt.parse(blob)
    return adt_chosen(root).prop(name), root


def memory_map_prop(blob: bytes, name: str):
    root, _ = adt.parse(blob)
    mmap = [c for c in adt_chosen(root).children if c.name == 'memory-map']
    assert len(mmap) == 1, 'ADT /chosen/memory-map missing'
    return mmap[0].prop(name)


def set_chosen_u64(blob: bytes, name: str, value: int) -> bytes:
    """Update a u64 /chosen property (dram-base, dram-size) in place."""
    root, end = adt.parse(blob)
    assert end == len(blob), 'ADT trailing bytes'
    chosen = adt_chosen(root)
    found = False
    for i, (n, flags, old) in enumerate(chosen.props):
        if n == name:
            assert len(old) == 8, f'{name} is not a u64 property'
            chosen.props[i] = (n, flags, struct.pack('<Q', value))
            found = True
    assert found, f'ADT /chosen has no {name}'
    out = adt.serialize(root)
    assert len(out) == len(blob), 'ADT size changed while updating /chosen'
    return out


def load_component(path):
    if not path:
        return None
    data = open(path, 'rb').read()
    assert data, f'empty component {path}'
    return data


def build(args) -> tuple[bytes, dict]:
    buf = open(args.kernel, 'rb').read()
    kernel = parse_macho(buf)
    assert kernel['ftype'] in (MH_EXECUTE, MH_FILESET), f'unsupported kernel filetype {kernel["ftype"]}'
    validate_layout(kernel, buf)
    segs = kernel['segs']
    lowest_seg = min(s['vmaddr'] for s in segs)
    # 16K XNU's start.s bootstraps the V=P and KVA mappings with 32 MiB L2 blocks whose
    # physical base is masked down to ARM_TT_L2_SIZE.  The window's virtual and physical
    # bases must therefore be congruent modulo 32 MiB.  As in the bootable Darwin 24 v2
    # payload, align virt_base 64 MiB down below the lowest segment (0xfffffff004000000
    # for __TEXT at 0xfffffff007004000) and put phys_base on a 32 MiB boundary
    # (0x840000000), so __TEXT lands at 0x843004000 rather than 0x840004000.
    virt_base = lowest_seg & ~(BLOCK_64M - 1)
    kernel_end = align_up(max(s['vmaddr'] + s['vmsize'] for s in segs), ALIGN16K)

    adt_orig = open(args.adt, 'rb').read()
    if args.development_manifest:
        import hashlib
        if not args.root_policies:
            raise ValueError('development manifest requires the root policy bundle')
        with open(args.root_policies, 'rb') as src:
            policies = src.read()
        if not policies.startswith(b'VROOTB01') or len(policies) <= 8:
            raise ValueError('invalid root policy bundle')
        tree, end = adt.parse(adt_orig)
        chosen = adt_chosen(tree)
        if end != len(adt_orig) or chosen.prop('boot-manifest-hash') is not None:
            raise ValueError('unexpected ADT layout or existing boot identity')
        # Development image-set identity, stable across Data resets. Add before layout.
        digest = hashlib.sha384(b'liuqin.mac001.dev.v1\0' + policies).digest()
        chosen.props.append(('boot-manifest-hash', 0, digest))
        adt_orig = adt.serialize(tree)
    mem_value, _ = find_prop(adt_orig, 'darwinboot-memory-size')
    assert mem_value is not None and len(mem_value) == 8, 'ADT has no /chosen/darwinboot-memory-size'
    mem_size = struct.unpack('<Q', mem_value)[0]
    assert 0x10000000 <= mem_size <= 0x200000000 and mem_size % 0x200000 == 0, 'invalid owned memory size'

    phys_base = align_up(args.phys_hint, BLOCK_L2)
    if args.liuqin_8g:
        tree, end = adt.parse(adt_orig)
        chosen = adt_chosen(tree)
        if (end != len(adt_orig) or phys_base != 0x840000000 or mem_size != 0x13fe00000
                or args.dram_base != 0x80000000 or 'memory-outside=0' in args.cmdline.split()
                or any(n.startswith('darwinboot-memory-outside') for n, _, _ in chosen.props)):
            raise ValueError('unexpected liuqin 8 GiB memory layout')
        # Intersection with iPadOS liuqin-memory-sm8475.json: exclude the HYP window.
        runs = struct.pack('<2Q', 0x800000000, 0x30000000)
        chosen.props.append(('darwinboot-memory-outside', 0, runs))
        adt_orig = adt.serialize(tree)
    if args.liuqin_12g:
        tree, end = adt.parse(adt_orig)
        chosen = adt_chosen(tree)
        if (end != len(adt_orig) or phys_base != 0x8e8000000 or mem_size != 0x180000000
                or args.dram_base != 0x80000000 or 'memory-outside=0' in args.cmdline.split()
                or any(n.startswith('darwinboot-memory-outside') for n, _, _ in chosen.props)):
            raise ValueError('unexpected liuqin 12 GiB memory layout')
        # 12 GiB candidate per docs/12G-ADAPT.md: 768 MiB low + 2686 MiB high outside (total 9598 MiB).
        runs = struct.pack('<4Q', 0x800000000, 0x30000000, 0x840000000, 0xa7e00000)
        chosen.props.append(('darwinboot-memory-outside', 0, runs))
        adt_orig = adt.serialize(tree)
    assert (phys_base - virt_base) % BLOCK_L2 == 0, 'V=P/KVA block mapping requires matching 32 MiB offsets'
    dram_base = args.dram_base if args.dram_base is not None else align_up(args.phys_hint, BLOCK_2M)
    dram_size = args.dram_size if args.dram_size is not None else (args.window_end - dram_base)
    assert dram_base % PAGE == 0 and dram_size % PAGE == 0 and dram_size > 0, 'bad DRAM range'
    if args.window_end:
        assert phys_base + mem_size <= args.window_end, (
            f'window {phys_base:#x}+{mem_size:#x} exceeds {args.window_end:#x}')
    assert dram_base <= phys_base and phys_base + mem_size <= dram_base + dram_size, (
        f'window {phys_base:#x}+{mem_size:#x} outside DRAM {dram_base:#x}+{dram_size:#x}')
    pa_of_va = lambda va: phys_base + (va - virt_base)

    data = load_component(args.data)
    trust = load_component(args.trustcache)
    addon = load_component(args.addon)
    vroot = load_component(args.root_policies)

    # Place components after the kernel exactly as DarwinBoot's PlaceImage does.
    adt_va = align_up(kernel_end, ALIGN16K)
    cur = align_up(adt_va + len(adt_orig), ALIGN16K)
    placements = []
    for label, blob in (('data', data), ('trustcache', trust), ('addon', addon), ('vroot', vroot)):
        if blob is None:
            continue
        va = cur
        placements.append((label, va, blob))
        cur = align_up(va + len(blob), ALIGN16K)
    boot_args_va = align_up(cur, ALIGN16K)
    boot_args_size = ALIGN16K
    used_end_pa = pa_of_va(boot_args_va + boot_args_size)
    assert pa_of_va(boot_args_va) <= phys_base + mem_size, 'components exceed the owned window'

    adt_blob = adt_orig
    # The firmware's nominal low DRAM range does not cover the high-bank kernel window.
    # XNU's gDramBase/gDramSize drive is_dram_addr() and WIMG selection; give it the
    # actual bank that holds the owned window (as the iPadOS 18 ADT does).
    adt_blob = set_chosen_u64(adt_blob, 'dram-base', dram_base)
    adt_blob = set_chosen_u64(adt_blob, 'dram-size', dram_size)
    for label, va, blob in placements:
        pa = pa_of_va(va)
        if label == 'data':
            name = 'PackedRAMDisk'
            if memory_map_prop(adt_blob, name) is None:
                name = 'RAMDisk'
            assert memory_map_prop(adt_blob, name) is not None, 'ADT has neither PackedRAMDisk nor RAMDisk for the Data seed'
            adt_blob = set_memory_map(adt_blob, name, pa, len(blob))
        elif label == 'trustcache':
            adt_blob = set_memory_map(adt_blob, 'TrustCache', pa, len(blob))
        elif label == 'addon':
            adt_blob = set_memory_map(adt_blob, 'GpuAddon', pa, len(blob))
        elif label == 'vroot':
            adt_blob = set_memory_map(adt_blob, 'RootPolicies', pa, len(blob))
    assert len(adt_blob) == len(adt_orig), 'ADT length changed'

    pieces = []
    for s in segs:
        pieces.append((s['vmaddr'], s['vmsize'], s['name'], buf[s['fileoff']:s['fileoff'] + s['filesize']]))
    pieces.append((adt_va, align_up(len(adt_blob), ALIGN16K), 'ADT', adt_blob))
    for label, va, blob in placements:
        pieces.append((va, align_up(len(blob), ALIGN16K), label, blob))
    # No payload piece may overlap another (root mappings were already checked).
    for i, a in enumerate(pieces):
        for b in pieces[:i]:
            assert a[0] + a[1] <= b[0] or b[0] + b[1] <= a[0], f'overlap between {a[2]} and {b[2]}'

    cmdline = args.cmdline.encode('ascii')
    if len(cmdline) > BOOT_LINE_LENGTH - 1:
        raise SystemExit(f'cmdline is {len(cmdline)} bytes; boot_args holds {BOOT_LINE_LENGTH - 1}')
    if b'\0' in cmdline:
        raise SystemExit('cmdline contains NUL')
    header_size = HEADER_SIZE + 32 * len(pieces)
    out = bytearray(header_size)
    table = []
    for vmaddr, vmsize, name, data_bytes in pieces:
        off = len(out)
        out += data_bytes
        out += b'\0' * (-len(out) & 15)
        table.append((vmaddr, vmsize, off, len(data_bytes)))
    struct.pack_into('<8sII', out, 0, MAGIC, 3, len(pieces))
    struct.pack_into('<10Q', out, 0x10, virt_base, kernel['entry'], adt_va, len(adt_blob),
                     kernel_end, phys_base, mem_size, boot_args_va, boot_args_size, used_end_pa)
    out[0x60:0x60 + len(cmdline)] = cmdline
    for i, entry in enumerate(table):
        struct.pack_into('<4Q', out, HEADER_SIZE + 32 * i, *entry)

    info = dict(
        format='LIUQIN03', kernel_filetype=kernel['ftype'], cputype=hex(kernel['cputype']),
        cpusub=hex(kernel['cpusub']), entry=hex(kernel['entry']), virt_base=hex(virt_base),
        kernel_end=hex(kernel_end), phys_base=hex(phys_base), mem_size=hex(mem_size),
        dram_base=hex(dram_base), dram_size=hex(dram_size),
        boot_args_va=hex(boot_args_va), used_end_pa=hex(used_end_pa), adt_va=hex(adt_va),
        adt_size=len(adt_blob), cmdline=cmdline.decode('ascii'), payload_bytes=len(out),
        pieces=[dict(name=n, vmaddr=hex(v), vmsize=hex(z), file_off=hex(o), file_size=hex(f))
                for (v, z, o, f), (_, _, n, _) in zip(table, pieces)],
        data_sha256=__import__('hashlib').sha256(data).hexdigest() if data else None,
        trust_sha256=__import__('hashlib').sha256(trust).hexdigest() if trust else None,
        addon_sha256=__import__('hashlib').sha256(addon).hexdigest() if addon else None,
        vroot_sha256=__import__('hashlib').sha256(vroot).hexdigest() if vroot else None,
    )
    return bytes(out), info


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('kernel', help='prelinked macOS kernel.macho (MH_FILESET or MH_EXECUTE)')
    ap.add_argument('adt', help='generated macOS kernel.macho.adt')
    ap.add_argument('out', help='LIUQIN03 payload to put in the boot ramdisk')
    ap.add_argument('--cmdline', required=True, help='XNU boot arguments (at most 1023 bytes)')
    ap.add_argument('--data', help='packed macOS Data seed (DBRDISK1)')
    ap.add_argument('--trustcache', help='combined macOS trust cache')
    ap.add_argument('--addon', help='NGPUADD2 GPU addon')
    ap.add_argument('--root-policies', help='VROOTB01 root policy bundle')
    ap.add_argument('--liuqin-8g', action='store_true', help='publish liuqin 8 GiB ABL high-bank grants')
    ap.add_argument('--liuqin-12g', action='store_true', help='publish liuqin 12 GiB ABL high-bank grants (candidate)')
    ap.add_argument('--development-manifest', action='store_true',
                    help='derive a development boot identity from the bundled root policies')
    ap.add_argument('--phys-hint', type=lambda v: int(v, 0), default=0x840000000,
                    help='first 2 MiB aligned physical RAM base of the owned window (default 0x840000000)')
    ap.add_argument('--window-end', type=lambda v: int(v, 0), default=0x97ff00000,
                    help='exclusive end of usable high DRAM before the reserved top MiB (liuqin 8 GB)')
    ap.add_argument('--dram-base', type=lambda v: int(v, 0), default=None,
                    help='DRAM base written to the ADT (default: 2 MiB aligned --phys-hint, 0x840000000)')
    ap.add_argument('--dram-size', type=lambda v: int(v, 0), default=None,
                    help='DRAM size written to the ADT (default: --window-end - dram-base, 5 GiB)')
    ap.add_argument('--info', help='write the build summary JSON here')
    args = ap.parse_args()
    blob, info = build(args)
    with open(args.out, 'wb') as f:
        f.write(blob)
    if args.info:
        with open(args.info, 'w') as f:
            json.dump(info, f, indent=2)
            f.write('\n')
    print(json.dumps({k: v for k, v in info.items() if k != 'pieces'}, indent=2))
    for p in info['pieces']:
        print(' ', p['name'], p['vmaddr'], p['vmsize'], p['file_size'])


if __name__ == '__main__':
    main()
