#!/usr/bin/env python3
"""Convert the mac001 HFS SHNGROOT raw image to an Android sparse (simg) image.

The logical image size is unchanged (the SHNGROOT manifest records it); runs of zero 4 KiB blocks
become DONT_CARE chunks and all other blocks are copied verbatim. No hashing or readback is done.
"""
import argparse
import json
import os
import struct
from pathlib import Path

MAGIC = 0xED26FF3A
BLOCK = 4096
MAX_CHUNK_BLOCKS = 1024          # 4 MiB per sparse chunk
RAW = 0xCAC1
DONT_CARE = 0xCAC3
ZERO_BLOCK = bytes(BLOCK)


class SparseWriter:
    def __init__(self, path: Path, total_blocks: int):
        self.path = path
        self.handle = path.open('wb', buffering=0)
        # total_chunks is patched after the pass; header fields are fixed.
        self.handle.write(struct.pack('<IHHHHIIII', MAGIC, 1, 0, 28, 12, BLOCK, total_blocks, 0, 0))
        self.chunks = 0
        self.raw_chunks = 0
        self.dontcare_chunks = 0
        self.raw_payload = 0

    def chunk(self, kind: int, blocks: int, payload=None):
        size = 12 + (0 if payload is None else len(payload))
        self.handle.write(struct.pack('<HHII', kind, 0, blocks, size))
        if payload is not None:
            self.handle.write(payload)
        self.chunks += 1
        if kind == RAW:
            self.raw_chunks += 1
            self.raw_payload += len(payload)
        else:
            self.dontcare_chunks += 1

    def emit(self, kind: int, blocks: int, payload=None):
        # Split long runs so every chunk stays small for bootloader download buffers.
        if kind == DONT_CARE:
            while blocks:
                take = min(blocks, MAX_CHUNK_BLOCKS)
                self.chunk(kind, take)
                blocks -= take
            return
        offset = 0
        while blocks:
            take = min(blocks, MAX_CHUNK_BLOCKS)
            self.chunk(kind, take, memoryview(payload)[offset * BLOCK:(offset + take) * BLOCK])
            offset += take
            blocks -= take

    def finish(self):
        self.handle.flush()
        self.handle.seek(20)
        self.handle.write(struct.pack('<I', self.chunks))
        self.handle.flush()
        self.handle.close()


def main():
    here = Path(__file__).resolve().parents[1]
    out_dir = here / 'core/UniXNU/out/liuqin/macos-27.3-26C5035r/liuqin_macos27/userdata'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, default=out_dir / 'userdata-root.img')
    parser.add_argument('--report', type=Path, default=out_dir / 'userdata-root.json')
    parser.add_argument('--output', type=Path, default=here / f"images/hfs-root-liuqin-mac001{'-12g' if os.environ.get('RAM_VARIANT', '12g') == '12g' else ''}.simg")
    parser.add_argument('--json-out', type=Path, default=here / f"build/mac001/hfs-root-liuqin-mac001{'-12g' if os.environ.get('RAM_VARIANT', '12g') == '12g' else ''}.simg.json")
    args = parser.parse_args()
    raw = args.raw.expanduser().resolve()
    report_path = args.report.expanduser().resolve()
    output = args.output.expanduser().resolve()
    if not raw.is_file() or not report_path.is_file():
        raise SystemExit(f'missing raw image or report: {raw} {report_path}')
    report = json.loads(report_path.read_text())
    if report.get('partition') != 'hfs':
        raise SystemExit(f'refusing: report targets {report.get("partition")!r}, not "hfs"')
    size = raw.stat().st_size
    if size != report.get('image_bytes') or size % BLOCK:
        raise SystemExit('raw image size differs from the report or is not 4 KiB aligned')
    if size > report.get('partition_bytes', 0):
        raise SystemExit('image exceeds the hfs partition')
    with raw.open('rb') as handle:
        head = handle.read(BLOCK)
    if head[:8] != b'SHNGROOT':
        raise SystemExit('raw image does not start with a SHNGROOT manifest')
    if output.exists():
        raise SystemExit(f'refusing to overwrite {output}')
    output.parent.mkdir(parents=True, exist_ok=True)
    total_blocks = size // BLOCK
    writer = SparseWriter(output, total_blocks)
    input_blocks = 4096                       # process 16 MiB at a time; bounds memory use
    done_blocks = 0
    try:
        with raw.open('rb', buffering=0) as handle:
            while True:
                data = handle.read(input_blocks * BLOCK)
                if not data:
                    break
                if len(data) % BLOCK:
                    raise SystemExit('short block read from raw image')
                blocks = len(data) // BLOCK
                index = 0
                while index < blocks:
                    zero = data[index * BLOCK:(index + 1) * BLOCK] == ZERO_BLOCK
                    end = index + 1
                    while end < blocks:
                        if (data[end * BLOCK:(end + 1) * BLOCK] == ZERO_BLOCK) != zero:
                            break
                        end += 1
                    if zero:
                        writer.emit(DONT_CARE, end - index)
                    else:
                        writer.emit(RAW, end - index, data[index * BLOCK:end * BLOCK])
                    index = end
                done_blocks += blocks
                if done_blocks // input_blocks % 64 == 0:      # every 1 GiB
                    print(f'hfs simg: {done_blocks // 256} MiB', flush=True)
        if done_blocks != total_blocks:
            raise SystemExit(f'image ended after {done_blocks} blocks, expected {total_blocks}')
        writer.finish()
    except BaseException:
        writer.handle.close()
        output.unlink(missing_ok=True)
        raise
    result = {
        'format': 'Android sparse (simg)',
        'source': str(raw),
        'output': str(output),
        'raw_bytes': size,
        'sparse_bytes': output.stat().st_size,
        'total_blocks': total_blocks,
        'block_bytes': BLOCK,
        'total_chunks': writer.chunks,
        'raw_chunks': writer.raw_chunks,
        'dont_care_chunks': writer.dontcare_chunks,
        'raw_payload_bytes': writer.raw_payload,
        'target_partition': 'hfs',
        'partition_bytes': report['partition_bytes'],
        'image_verification': 'sparse chunks generated from the verified raw image; no readback',
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
