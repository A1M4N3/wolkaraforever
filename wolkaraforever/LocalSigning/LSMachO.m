#import "LSMachO.h"

typedef struct {
    uint64_t vmaddr, vmsize, fileoff, filesize;
} ls_segment;

// Mach-O constants we rely on (avoid pulling in mach-o headers so field
// offsets below stay explicit and reviewable).
#define LS_MH_MAGIC_64 0xfeedfacfu
#define LS_CPU_TYPE_ARM64 0x0100000cu
#define LS_MH_DYLIB 0x6u
#define LS_LC_SYMTAB 0x2u
#define LS_LC_DYSYMTAB 0xbu
#define LS_LC_SEGMENT_64 0x19u
#define LS_LC_CODE_SIGNATURE 0x1du
#define LS_LC_SEGMENT_SPLIT_INFO 0x1eu
#define LS_LC_DYLD_INFO 0x22u
#define LS_LC_DYLD_INFO_ONLY 0x80000022u
#define LS_LC_FUNCTION_STARTS 0x26u
#define LS_LC_DATA_IN_CODE 0x29u
#define LS_LC_DYLIB_CODE_SIGN_DRS 0x2bu
#define LS_LC_ENCRYPTION_INFO_64 0x2cu
#define LS_LC_LINKER_OPTIMIZATION_HINT 0x2eu
#define LS_LC_NOTE 0x31u
#define LS_LC_DYLD_EXPORTS_TRIE 0x80000033u
#define LS_LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define LS_LC_ATOM_INFO 0x36u
#define LS_LC_FUNCTION_VARIANTS 0x37u
#define LS_LC_FUNCTION_VARIANT_FIXUPS 0x38u
#define LS_LC_LAZY_LOAD_DYLIB_INFO 0x3au
#define LS_S_ZEROFILL 0x1u
#define LS_S_GB_ZEROFILL 0xcu
#define LS_S_THREAD_LOCAL_ZEROFILL 0x12u

// Records a file range referenced by load command `i`: it must lie inside the
// file and past the load commands; the lowest start bounds the header pad.
static BOOL ls_note_range(ls_buf f, ls_macho *m, uint32_t i, uint64_t off, uint64_t size, NSError **error) {
    if (size == 0) return YES;
    if (off > f.len || size > f.len - off)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load command %u references [%#llx, +%#llx) outside the file (%zu bytes)", i, off, size, f.len);
    if (off < m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load command %u references data at %#llx inside the load commands", i, off);
    if (off < m->contentStart) m->contentStart = (size_t)off;
    return YES;
}

static bool ls_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
    return alen && blen && a < b + blen && b < a + alen;
}

// Validates the header, load commands and segment layout that signing depends on: every
// segment inside the file and without
// VM wrap, no overlapping segments, exactly one __TEXT (at file offset 0,
// containing the load commands) and one __LINKEDIT (last in file and VM
// order, ending at EOF), every referenced data range inside the file and past
// the load commands, and no LC_CODE_SIGNATURE yet.
BOOL ls_macho_parse(ls_buf f, ls_macho *m, NSError **error) {
    memset(m, 0, sizeof(*m));
    uint32_t magic, cputype;
    if (!ls_r32le(f, 0, &magic) || !ls_r32le(f, 4, &cputype))
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated Mach-O header (%zu bytes)", f.len);
    if (magic != LS_MH_MAGIC_64)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"not a thin 64-bit Mach-O (magic 0x%08x); fat or 32-bit inputs are unsupported", magic);
    if (cputype != LS_CPU_TYPE_ARM64)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"not an arm64 Mach-O (cputype 0x%08x)", cputype);
    uint32_t filetype;
    if (f.len < 32 || !ls_r32le(f, 12, &filetype) || !ls_r32le(f, 16, &m->ncmds) ||
        !ls_r32le(f, 20, &m->sizeofcmds))
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated Mach-O header");
    if (filetype != LS_MH_DYLIB)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"Mach-O file type %u is not a dylib; a page container is one", filetype);
    if (m->ncmds > 4096)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"implausible ncmds %u", m->ncmds);
    uint64_t cmdsEnd64 = 32ull + m->sizeofcmds;
    if (cmdsEnd64 > f.len)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load commands (%u bytes) extend past end of file (%zu)", m->sizeofcmds, f.len);
    m->cmdsEnd = (size_t)cmdsEnd64;
    m->contentStart = f.len;

    NSMutableData *segStore = [NSMutableData dataWithLength:(m->ncmds + 1) * sizeof(ls_segment)];
    ls_segment *segs = segStore.mutableBytes;
    uint32_t nsegs = 0;
    size_t off = 32;
    for (uint32_t i = 0; i < m->ncmds; i++) {
        uint32_t cmd, cmdsize;
        if (m->cmdsEnd - off < 8 || !ls_r32le(f, off, &cmd) || !ls_r32le(f, off + 4, &cmdsize))
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated load command %u", i);
        if (cmdsize < 8 || (cmdsize & 7) != 0 || cmdsize > m->cmdsEnd - off)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed load command %u (cmd 0x%x size %u)", i, cmd, cmdsize);
        switch (cmd) {
        case LS_LC_SEGMENT_64: {
            uint32_t nsects;
            uint64_t vmaddr, vmsize, fileoff, filesize;
            if (cmdsize < 72 || !ls_r64le(f, off + 24, &vmaddr) || !ls_r64le(f, off + 32, &vmsize) ||
                !ls_r64le(f, off + 40, &fileoff) || !ls_r64le(f, off + 48, &filesize) ||
                !ls_r32le(f, off + 64, &nsects))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"short LC_SEGMENT_64 at command %u", i);
            if ((uint64_t)cmdsize != 72ull + 80ull * nsects)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"LC_SEGMENT_64 %u: section array (%u sections) does not match cmdsize %u", i, nsects, cmdsize);
            char segname[17];
            memcpy(segname, f.p + off + 8, 16);
            segname[16] = '\0';
            NSString *shown = ls_escape_bytes((const uint8_t *)segname, strlen(segname), 16);
            if (fileoff > f.len || filesize > f.len - fileoff)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ [%#llx, +%#llx) extends past end of file (%zu bytes)", shown, fileoff, filesize, f.len);
            if (vmsize > UINT64_MAX - vmaddr)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ VM range [%#llx, +%#llx) wraps", shown, vmaddr, vmsize);
            if (filesize > vmsize)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ filesize %#llx exceeds vmsize %#llx", shown, filesize, vmsize);
            if (fileoff > 0 && filesize > 0) {
                if (fileoff < m->cmdsEnd)
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ at file offset %#llx overlaps the load commands", shown, fileoff);
                if (fileoff < m->contentStart) m->contentStart = (size_t)fileoff;
            }
            // section_64: sectname[16] segname[16] addr size offset align
            // reloff nreloc flags ...; size at +40, offset at +48, flags at +64.
            for (uint32_t s = 0; s < nsects; s++) {
                size_t soff = off + 72 + 80 * (size_t)s;
                uint64_t sectSize;
                uint32_t sectOff, sflags;
                if (!ls_r64le(f, soff + 40, &sectSize) || !ls_r32le(f, soff + 48, &sectOff) ||
                    !ls_r32le(f, soff + 64, &sflags))
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated section %u of command %u", s, i);
                uint32_t type = sflags & 0xff;
                if (sectSize == 0 || type == LS_S_ZEROFILL || type == LS_S_GB_ZEROFILL ||
                    type == LS_S_THREAD_LOCAL_ZEROFILL)
                    continue; // no file content
                if (sectOff < m->cmdsEnd)
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"section %u of segment %@ at file offset %#x overlaps the load commands", s, shown, sectOff);
                if (sectOff < fileoff || sectOff - fileoff > filesize || sectSize > filesize - (sectOff - fileoff))
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"section %u of segment %@ [%#x, +%#llx) lies outside the segment's file range",
                             s, shown, sectOff, sectSize);
                if (sectOff < m->contentStart) m->contentStart = sectOff;
            }
            if (strcmp(segname, "__TEXT") == 0) {
                if (m->hasText) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"more than one __TEXT segment");
                m->hasText = true;
                m->textFileoff = fileoff;
                m->textFilesize = filesize;
            }
            if (strcmp(segname, "__LINKEDIT") == 0) {
                if (m->hasLinkedit) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"more than one __LINKEDIT segment");
                m->hasLinkedit = true;
                m->linkeditCmdOff = off;
                m->leVmaddr = vmaddr;
                m->leVmsize = vmsize;
                m->leFileoff = fileoff;
                m->leFilesize = filesize;
            } else {
                segs[nsegs++] = (ls_segment){ vmaddr, vmsize, fileoff, filesize };
            }
            break;
        }
        case LS_LC_CODE_SIGNATURE:
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"input already has LC_CODE_SIGNATURE; refusing to re-sign");
        case LS_LC_SEGMENT_SPLIT_INFO:
        case LS_LC_FUNCTION_STARTS:
        case LS_LC_DATA_IN_CODE:
        case LS_LC_DYLIB_CODE_SIGN_DRS:
        case LS_LC_LINKER_OPTIMIZATION_HINT:
        case LS_LC_DYLD_EXPORTS_TRIE:
        case LS_LC_DYLD_CHAINED_FIXUPS:
        case LS_LC_ATOM_INFO:
        case LS_LC_FUNCTION_VARIANTS:
        case LS_LC_FUNCTION_VARIANT_FIXUPS:
        case LS_LC_LAZY_LOAD_DYLIB_INFO: {
            uint32_t dataoff, datasize;
            if (cmdsize != 16 || !ls_r32le(f, off + 8, &dataoff) || !ls_r32le(f, off + 12, &datasize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed linkedit_data_command %u (cmd 0x%x size %u)", i, cmd, cmdsize);
            if (!ls_note_range(f, m, i, dataoff, datasize, error)) return NO;
            break;
        }
        case LS_LC_SYMTAB: {
            uint32_t symoff, nsyms, stroff, strsize;
            if (cmdsize != 24 || !ls_r32le(f, off + 8, &symoff) || !ls_r32le(f, off + 12, &nsyms) ||
                !ls_r32le(f, off + 16, &stroff) || !ls_r32le(f, off + 20, &strsize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_SYMTAB (command %u)", i);
            if (!ls_note_range(f, m, i, symoff, (uint64_t)nsyms * 16, error)) return NO;
            if (!ls_note_range(f, m, i, stroff, strsize, error)) return NO;
            break;
        }
        case LS_LC_DYSYMTAB: {
            // tocoff/ntoc, modtaboff/nmodtab, extrefsymoff/nextrefsyms,
            // indirectsymoff/nindirectsyms, extreloff/nextrel, locreloff/nlocrel
            static const uint32_t entrySize[6] = { 8, 56, 4, 4, 8, 8 };
            if (cmdsize != 80) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_DYSYMTAB (command %u)", i);
            for (unsigned k = 0; k < 6; k++) {
                uint32_t tOff, tCount;
                ls_r32le(f, off + 32 + 8 * k, &tOff);
                ls_r32le(f, off + 36 + 8 * k, &tCount);
                if (!ls_note_range(f, m, i, tOff, (uint64_t)tCount * entrySize[k], error)) return NO;
            }
            break;
        }
        case LS_LC_DYLD_INFO:
        case LS_LC_DYLD_INFO_ONLY:
            // rebase, bind, weak_bind, lazy_bind, export: (off, size) pairs
            if (cmdsize != 48) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_DYLD_INFO (command %u)", i);
            for (unsigned k = 0; k < 5; k++) {
                uint32_t tOff, tSize;
                ls_r32le(f, off + 8 + 8 * k, &tOff);
                ls_r32le(f, off + 12 + 8 * k, &tSize);
                if (!ls_note_range(f, m, i, tOff, tSize, error)) return NO;
            }
            break;
        case LS_LC_ENCRYPTION_INFO_64: {
            uint32_t cryptoff, cryptsize;
            if (cmdsize != 24 || !ls_r32le(f, off + 8, &cryptoff) || !ls_r32le(f, off + 12, &cryptsize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_ENCRYPTION_INFO_64 (command %u)", i);
            if (!ls_note_range(f, m, i, cryptoff, cryptsize, error)) return NO;
            break;
        }
        case LS_LC_NOTE: {
            uint64_t noteOff, noteSize;
            if (cmdsize != 40 || !ls_r64le(f, off + 24, &noteOff) || !ls_r64le(f, off + 32, &noteSize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_NOTE (command %u)", i);
            if (!ls_note_range(f, m, i, noteOff, noteSize, error)) return NO;
            break;
        }
        default:
            break;
        }
        off += cmdsize;
    }
    if (off != m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load commands do not end on sizeofcmds boundary");
    if (!m->hasText) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"no __TEXT segment found");
    if (!m->hasLinkedit) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"no __LINKEDIT segment found");
    // dyld maps the header and load commands through __TEXT. Once __TEXT
    // covers [0, cmdsEnd), the pairwise check below also rejects any other
    // segment mapping the header.
    if (m->textFileoff != 0 || m->textFilesize < m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__TEXT [%#llx, +%#llx) must start at file offset 0 and contain the load commands (%#zx bytes)",
                 m->textFileoff, m->textFilesize, m->cmdsEnd);
    if (m->leFileoff < m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT at file offset %#llx overlaps the load commands", m->leFileoff);
    for (uint32_t a = 0; a < nsegs; a++) {
        if (segs[a].filesize && segs[a].fileoff + segs[a].filesize > m->leFileoff)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT is not the last segment in the file (a segment ends at %#llx, __LINKEDIT starts at %#llx)",
                     segs[a].fileoff + segs[a].filesize, m->leFileoff);
        if (segs[a].vmsize && segs[a].vmaddr + segs[a].vmsize > m->leVmaddr)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT is not the last segment in memory (a segment ends at %#llx, __LINKEDIT starts at %#llx)",
                     segs[a].vmaddr + segs[a].vmsize, m->leVmaddr);
        for (uint32_t b = a + 1; b < nsegs; b++) {
            if (ls_overlap(segs[a].fileoff, segs[a].filesize, segs[b].fileoff, segs[b].filesize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segments overlap in the file at %#llx and %#llx", segs[a].fileoff, segs[b].fileoff);
            if (ls_overlap(segs[a].vmaddr, segs[a].vmsize, segs[b].vmaddr, segs[b].vmsize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segments overlap in memory at %#llx and %#llx", segs[a].vmaddr, segs[b].vmaddr);
        }
    }
    // The signature is appended after the file, inside a grown __LINKEDIT;
    // trailing bytes outside every segment are not supported.
    if (m->leFileoff + m->leFilesize != f.len)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT [%#llx, +%#llx) does not end at the end of the file (%zu bytes)",
                 m->leFileoff, m->leFilesize, f.len);
    return YES;
}

BOOL ls_macho_check_signature_room(ls_buf f, const ls_macho *m, NSError **error) {
    // LC_CODE_SIGNATURE goes into the header pad right after the load commands, so no file offset
    // moves. Those bytes must lie inside __TEXT and be zero: data of a load command this parser
    // does not model is never overwritten.
    size_t freeSpace = m->contentStart - m->cmdsEnd;
    if (freeSpace < 16)
        return ls_fail(error, LSContainerSignerErrorMalformedInput,
                       @"no room for LC_CODE_SIGNATURE: %zu bytes of header pad, need 16", freeSpace);
    if (m->cmdsEnd + 16 > m->textFilesize)
        return ls_fail(error, LSContainerSignerErrorMalformedInput,
                       @"no room for LC_CODE_SIGNATURE inside __TEXT (%#llx bytes, load commands end at %#zx)",
                       m->textFilesize, m->cmdsEnd);
    if (!ls_all_zero(f.p + m->cmdsEnd, 16))
        return ls_fail(error, LSContainerSignerErrorMalformedInput,
                       @"header pad after the load commands (%#zx) is not zero-filled", m->cmdsEnd);
    return YES;
}

NSMutableData *ls_macho_stamp_signature(NSData *input, const ls_macho *m, uint32_t sigOff, uint32_t datasize,
                                        NSError **error) {
    uint64_t leFilesize = (uint64_t)sigOff + datasize - m->leFileoff;
    uint64_t leVmsize = MAX(m->leVmsize, (leFilesize + 0x3fff) & ~(uint64_t)0x3fff);
    if (leVmsize > UINT64_MAX - m->leVmaddr) {
        ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT VM range would wrap");
        return nil;
    }
    NSMutableData *img = [NSMutableData dataWithData:input];
    uint8_t csCmd[16] = { LS_LC_CODE_SIGNATURE, 0, 0, 0, 16 };
    ls_put32le(csCmd + 8, sigOff);
    ls_put32le(csCmd + 12, datasize);
    [img replaceBytesInRange:NSMakeRange(m->cmdsEnd, 16) withBytes:csCmd length:16];
    uint8_t *b = img.mutableBytes;
    ls_put32le(b + 16, m->ncmds + 1);
    ls_put32le(b + 20, m->sizeofcmds + 16);
    ls_put64le(b + m->linkeditCmdOff + 32, leVmsize);
    ls_put64le(b + m->linkeditCmdOff + 48, leFilesize);
    [img setLength:sigOff];
    return img;
}
