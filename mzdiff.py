#!/usr/bin/env python3

"""Semantic comparison of DOS MZ executables."""

import re
import sys
from argparse import ArgumentParser
from collections import deque, namedtuple
from difflib import SequenceMatcher
from struct import unpack

parser = ArgumentParser(description=__doc__)
parser.add_argument('file1', help='Original file')
parser.add_argument('file2', help='Modified file')
parser.add_argument(
	'-c', '--color', action='store_true',
	help='Enable colored output',
)
parser.add_argument(
	'--semantic', action='store_true',
	help='Ignore equivalent 16-bit x86 instruction encodings',
)
parser.add_argument(
	'--map', dest='map_file',
	help='TLINK .MAP file for --semantic',
)

MZHeader = namedtuple('MZHeader', [
	'magic',
	'bytes_on_last_page',
	'number_of_pages',
	'number_of_relocations',
	'header_paragraphs',
	'minimum_extra_allocation',
	'maximum_extra_allocation',
	'initial_relative_ss',
	'initial_sp',
	'checksum',
	'initial_ip',
	'initial_relative_cs',
	'relocation_table_offset',
	'overlay_number'
])
MZ_COL_LEN = max(len(i) for i in MZHeader._fields)

Reloc = namedtuple('Reloc', ['ofs', 'sgm'])

MZ = namedtuple('MZ', ['mz_header', 'mz_rest', 'relocs', 'rel_rest', 'prog'])

MapSegment = namedtuple('MapSegment', ['start', 'stop', 'name', 'cls'])
MapPublic = namedtuple('MapPublic', ['addr', 'name'])
Map = namedtuple('Map', ['segments', 'publics'])


def read_to(file, pos):
	return file.read(pos - file.tell())


def hexdump(bytes, offset=0):
	BYTES_PER_LINE = 16

	def fmt_line(bytepos, line):
		return '%05X ' % (bytepos) + line

	if len(bytes) > BYTES_PER_LINE and bytes.count(0) == len(bytes):
		return [fmt_line(offset, ' (%Xh bytes of zero padding)' % len(bytes))]
	else:
		ret = []
		for i in range(0, len(bytes), BYTES_PER_LINE):
			line = ''.join(' %02X' % by for by in bytes[i:i + BYTES_PER_LINE])
			ret.append(fmt_line(i + offset, line))
	return ret


def mz_header_read(file):
	return MZHeader._make(unpack('<14H', file.read(14 * 2)))


def mz_header_fieldname_str(field):
	if field[-3] == '_':
		field = field[:-2] + field[-2:].upper()
	return field[0].upper() + field[1:].replace('_', ' ')


def mz_header_field_str(field, val):
	return '{:<{w}} {}'.format(
		mz_header_fieldname_str(field) + ':', '%4Xh' % val, w=MZ_COL_LEN + 1
	)


def mz_header_diff(mz_headers):
	ret = []
	for field in MZHeader._fields:
		vals = [getattr(i, field) for i in mz_headers]
		if vals[0] != vals[1]:
			ret.append('-' + mz_header_field_str(field, vals[0]))
			ret.append('+' + mz_header_field_str(field, vals[1]))
	return ret


def relocs_read(file, count):
	return frozenset({
		Reloc._make(unpack('<HH', file.read(4))) for i in range(count)
	})


def relocs_str(reloc):
	return "%04X:%04X" % (reloc.sgm, reloc.ofs)


def relocs_diff(relocs):
	return \
		['-' + relocs_str(i) for i in relocs[0] - relocs[1]] +\
		['+' + relocs_str(i) for i in relocs[1] - relocs[0]]


def binary_diff_str(bytes, op, offset=0):
	ret = []
	dump1 = hexdump(bytes[0][op[1]:op[2]], op[1] + offset)
	dump2 = hexdump(bytes[1][op[3]:op[4]], op[3] + offset)
	if op[0] == 'equal':
		ret += [' ' + i for i in dump1]
	if op[0] == 'replace' or op[0] == 'delete':
		ret += ['-' + i for i in dump1]
	if op[0] == 'replace' or op[0] == 'insert':
		ret += ['+' + i for i in dump2]
	return ret


def binary_diff(bytes):
	ret = []
	# Since SequenceMatcher is very, *very* slow, we first search for the
	# first byte that differs in both buffers in order to reduce the number of
	# bytes handed to that function.
	offset = 0
	for offset in range(min(len(bytes[0]), len(bytes[1]))):
		if bytes[0][offset] != bytes[1][offset]:
			break
	bytes = [i[offset:] for i in bytes]
	diff = SequenceMatcher(None, bytes[0], bytes[1])
	for i in diff.get_grouped_opcodes():
		for j in i:
			ret.extend(binary_diff_str(bytes, j, offset))
	return ret


def section_diff(diff_func, sct_val, sct_name, mzs):
	ret = deque(diff_func([getattr(i, sct_val) for i in mzs]))
	if len(ret):
		ret.appendleft(sct_name + ':')
		ret.append('')
	return list(ret)


def mz_header_semantic_diff(mz_headers):
	skip = {
		'bytes_on_last_page',
		'number_of_pages',
		'header_paragraphs',
		'checksum',
		'relocation_table_offset',
	}
	ret = []
	for field in MZHeader._fields:
		if field in skip:
			continue
		vals = [getattr(i, field) for i in mz_headers]
		if vals[0] != vals[1]:
			ret.append('-' + mz_header_field_str(field, vals[0]))
			ret.append('+' + mz_header_field_str(field, vals[1]))
	return ret


def byte_diff_ranges(bytes):
	ret = []
	length = min(len(bytes[0]), len(bytes[1]))
	i = 0
	while i < length:
		if bytes[0][i] == bytes[1][i]:
			i += 1
			continue
		start = i
		while i < length and bytes[0][i] != bytes[1][i]:
			i += 1
		ret.append((start, i))
	if len(bytes[0]) != len(bytes[1]):
		ret.append((length, max(len(bytes[0]), len(bytes[1]))))
	return ret


def zero_padded_equal(bytes):
	return bytes[0].rstrip(b'\0') == bytes[1].rstrip(b'\0')


def mz_size(header):
	if header.bytes_on_last_page == 0:
		return header.number_of_pages * 512
	return ((header.number_of_pages - 1) * 512) + header.bytes_on_last_page


def mz_prog_len(mz):
	return mz_size(mz.mz_header) - (mz.mz_header.header_paragraphs * 16)


def mz_prog_image(mz):
	return mz.prog[:mz_prog_len(mz)]


def mz_prog_tail(mz):
	return mz.prog[mz_prog_len(mz):]


def mz_read(fn):
	with open(fn, 'rb') as f:
		mz_header = mz_header_read(f)
		if mz_header.magic != 0x5A4D:
			sys.exit(
				"{}: '{}' is not a MZ executable.".format(sys.argv[0], fn)
			)
		return MZ(
			mz_header,
			read_to(f, mz_header.relocation_table_offset),
			relocs_read(f, mz_header.number_of_relocations),
			read_to(f, mz_header.header_paragraphs * 16),
			f.read()
		)


def map_read(fn):
	segments = []
	publics = []
	in_publics = False
	with open(fn, encoding='utf-8', errors='replace') as f:
		for line in f:
			m = re.match(
				r'\s*([0-9A-F]{5})H\s+([0-9A-F]{5})H\s+'
				r'[0-9A-F]{5}H\s+(\S+)\s+(\S+)\s*$',
				line
			)
			if m:
				segments.append(MapSegment(
					int(m.group(1), 16),
					int(m.group(2), 16) + 1,
					m.group(3),
					m.group(4)
				))

			if line.strip() == 'Address         Publics by Value':
				in_publics = True
				continue
			if in_publics and line.startswith('Program entry point'):
				in_publics = False
				continue
			if not in_publics:
				continue

			m = re.match(
				r'\s*([0-9A-F]{4}):([0-9A-F]{4})\s+'
				r'(?:(?:Abs|idle)\s+)?(.+?)\s*$',
				line
			)
			if m:
				publics.append(MapPublic(
					(int(m.group(1), 16) * 16) + int(m.group(2), 16),
					m.group(3)
				))
	return Map(sorted(segments), sorted(set(publics)))


def map_segment(map, pos):
	for seg in map.segments:
		if seg.start <= pos < seg.stop:
			return seg
	return None


def map_public_range(map, seg, pos):
	prev = None
	next = None
	for public in map.publics:
		if public.addr < seg.start:
			continue
		if public.addr >= seg.stop:
			break
		if public.addr <= pos:
			prev = public
		else:
			next = public
			break
	if prev is None:
		return MapPublic(seg.start, seg.name), (next.addr if next else seg.stop)
	return prev, (next.addr if next else seg.stop)


def map_padding_between_publics(map, pos, end):
	seg = map_segment(map, pos)
	if seg is None:
		return None
	public, stop = map_public_range(map, seg, pos)
	if end == stop and pos > public.addr:
		return public, seg
	return None


def relocs_touch(mzs, start, stop):
	for mz in mzs:
		for reloc in mz.relocs:
			pos = (reloc.sgm * 16) + reloc.ofs
			if start < (pos + 2) and pos < stop:
				return True
	return False


def has_zero_side(bytes, start, stop):
	return any(all(i == 0 for i in b[start:stop]) for b in bytes)


def disasm_norm(bytes, start, stop):
	try:
		from capstone import CS_ARCH_X86, CS_MODE_16, Cs
	except ImportError:
		sys.exit('mzdiff: pip install capstone for --semantic-x86')

	md = Cs(CS_ARCH_X86, CS_MODE_16)
	ret = []
	last = start
	for i in md.disasm(bytes[start:stop], start):
		ret.append((
			i.mnemonic.lower(),
			i.op_str.lower().replace(' ', '')
		))
		last = i.address + len(i.bytes)
	if any(bytes[last:stop]):
		ret.append(('.byte', bytes[last:stop].hex()))
	return ret


def code_equal(bytes, start, stop):
	return disasm_norm(bytes[0], start, stop) == disasm_norm(bytes[1], start, stop)


def semantic_code_equal(bytes, start, stop, diff_start, diff_stop):
	if code_equal(bytes, start, stop):
		return True
	if diff_stop == stop and has_zero_side(bytes, diff_start, diff_stop):
		return code_equal(bytes, start, diff_start)
	return False


def semantic_padding_equal(bytes, mzs, map, start, stop):
	if not has_zero_side(bytes, start, stop):
		return False
	if relocs_touch(mzs, start, stop):
		return False
	return map_padding_between_publics(map, start, stop) is not None


def semantic_prog_diff(mzs, map):
	bytes = [mz_prog_image(i) for i in mzs]
	ret = []
	for start, stop in byte_diff_ranges(bytes):
		seg = map_segment(map, start)
		if stop > len(bytes[0]) or stop > len(bytes[1]):
			if zero_padded_equal(bytes):
				continue
			ret.extend(binary_diff_str(bytes, ('replace', start, stop, start, stop)))
			continue

		if seg and seg.cls == 'CODE':
			public, public_stop = map_public_range(map, seg, start)
			if semantic_code_equal(bytes, public.addr, public_stop, start, stop):
				continue
			name = '%s:%s' % (seg.name, public.name)
		elif semantic_padding_equal(bytes, mzs, map, start, stop):
			continue
		else:
			name = seg.name if seg else 'unknown'

		ret.append('@%05X %s' % (start, name))
		ret.extend(binary_diff_str(bytes, ('replace', start, stop, start, stop)))

	if not zero_padded_equal([mz_prog_tail(i) for i in mzs]):
		ret.append('@%05X tail' % min(mz_prog_len(i) for i in mzs))
		ret.extend(binary_diff([mz_prog_tail(i) for i in mzs]))
	return ret


def mz_semantic_diff(mzs, map):
	return (
		section_diff(mz_header_semantic_diff, 'mz_header', 'MZ header', mzs)
		+ section_diff(relocs_diff, 'relocs', 'Relocations', mzs)
		+ section_diff(lambda _: semantic_prog_diff(mzs, map), 'prog', 'Program image', mzs)
	)


def mz_diff(files, color=True, semantic=False, map_file=None):
	mzs = [mz_read(fn) for fn in files]
	if semantic:
		ret = deque(mz_semantic_diff(mzs, map_read(map_file)))
	else:
		ret = deque(
			section_diff(mz_header_diff, 'mz_header', 'MZ header', mzs)
			+ section_diff(binary_diff, 'mz_rest', 'After MZ header', mzs)
			+ section_diff(relocs_diff, 'relocs', 'Relocations', mzs)
			+ section_diff(binary_diff, 'rel_rest', 'After relocations', mzs)
			+ section_diff(binary_diff, 'prog', 'Program image', mzs)
		)
	if len(ret):
		ret.appendleft('+++ ' + files[1] + '\n')
		ret.appendleft('--- ' + files[0])
		ret.pop() # remove final newline
	if color:
		from colorama import Fore, Style, init
		init()
		for i in ret:
			if len(i) and i[0] == '-':
				print(Fore.RED + Style.BRIGHT, end='')
			elif len(i) and i[0] == '+':
				print(Fore.GREEN + Style.BRIGHT, end='')
			print(i + Style.RESET_ALL)
	elif len(ret):
		print('\n'.join(ret))
	return len(ret) != 0


if __name__ == '__main__':
	arg = parser.parse_args()
	if arg.semantic and arg.map_file is None:
		parser.error('--semantic requires --map')
	sys.exit(mz_diff(
		(arg.file1, arg.file2), arg.color, arg.semantic, arg.map_file
	))
