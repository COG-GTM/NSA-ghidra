/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.elf;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.bin.ByteArrayProvider;

/**
 * Tests ELF header parsing against small hand-built ELF images.
 */
public class ElfHeaderTest extends AbstractGenericTest {

	private static final int TEXT_SIZE = 16;
	/** Physical and virtual segment addresses differ so that swapped fields are detected */
	private static final long PADDR_DELTA = 0x10000;

	/** The 64-bit address does not fit in 32 bits, so truncated reads are detected */
	private static long textAddr(boolean is64) {
		return is64 ? 0x1234_5678_0040_1000L : 0x401000L;
	}

	private static long entry(boolean is64) {
		return textAddr(is64) + 4;
	}

	private static final String SHSTRTAB = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
	private static final String STRTAB = "\0main\0helper\0";

	/** File offsets of the pieces of the image produced by {@link #buildElf} */
	private static class Layout {
		int phoff;
		int textOff;
		int symtabOff;
		int strtabOff;
		int shstrtabOff;
		int shoff;
	}

	private final Layout layout = new Layout();

	private static void putWord(ByteBuffer buf, boolean is64, long value) {
		if (is64) {
			buf.putLong(value);
		}
		else {
			buf.putInt((int) value);
		}
	}

	private static void putSection(ByteBuffer buf, boolean is64, int name, int type, long flags,
			long addr, long offset, long size, int link, int info, long align, long entsize) {
		buf.putInt(name);
		buf.putInt(type);
		putWord(buf, is64, flags);
		putWord(buf, is64, addr);
		putWord(buf, is64, offset);
		putWord(buf, is64, size);
		buf.putInt(link);
		buf.putInt(info);
		putWord(buf, is64, align);
		putWord(buf, is64, entsize);
	}

	private static void putSymbol(ByteBuffer buf, boolean is64, int name, long value, long size,
			int info, int shndx) {
		buf.putInt(name);
		if (is64) {
			buf.put((byte) info);
			buf.put((byte) 0);
			buf.putShort((short) shndx);
			buf.putLong(value);
			buf.putLong(size);
		}
		else {
			buf.putInt((int) value);
			buf.putInt((int) size);
			buf.put((byte) info);
			buf.put((byte) 0);
			buf.putShort((short) shndx);
		}
	}

	/**
	 * Builds an executable ELF with one PT_LOAD program header and five sections 
	 * (null, .text, .symtab, .strtab, .shstrtab).  The symbol table holds the null symbol, 
	 * a local function "helper" and a global function "main".
	 */
	private byte[] buildElf(boolean is64, boolean littleEndian) {
		int ehsize = is64 ? 64 : 52;
		int phentsize = is64 ? 56 : 32;
		int shentsize = is64 ? 64 : 40;
		int symsize = is64 ? 24 : 16;

		layout.phoff = ehsize;
		layout.textOff = layout.phoff + phentsize;
		layout.symtabOff = layout.textOff + TEXT_SIZE;
		layout.strtabOff = layout.symtabOff + 3 * symsize;
		layout.shstrtabOff = layout.strtabOff + STRTAB.length();
		layout.shoff = layout.shstrtabOff + SHSTRTAB.length();

		ByteBuffer buf = ByteBuffer.allocate(layout.shoff + 5 * shentsize);
		buf.order(littleEndian ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);

		buf.put(new byte[] { 0x7f, 'E', 'L', 'F' });
		buf.put(is64 ? ElfConstants.ELF_CLASS_64 : ElfConstants.ELF_CLASS_32);
		buf.put(littleEndian ? ElfConstants.ELF_DATA_LE : ElfConstants.ELF_DATA_BE);
		buf.put((byte) 1); // EI_VERSION
		buf.put((byte) 3); // EI_OSABI
		buf.put((byte) 2); // EI_ABIVERSION
		buf.put(new byte[7]);
		buf.putShort(ElfConstants.ET_EXEC);
		buf.putShort(is64 ? ElfConstants.EM_X86_64 : ElfConstants.EM_386);
		buf.putInt(1); // e_version
		putWord(buf, is64, entry(is64));
		putWord(buf, is64, layout.phoff);
		putWord(buf, is64, layout.shoff);
		buf.putInt(0x1234); // e_flags
		buf.putShort((short) ehsize);
		buf.putShort((short) phentsize);
		buf.putShort((short) 1); // e_phnum
		buf.putShort((short) shentsize);
		buf.putShort((short) 5); // e_shnum
		buf.putShort((short) 4); // e_shstrndx

		// PT_LOAD, R+X, covering .text
		buf.putInt(ElfProgramHeaderConstants.PT_LOAD);
		if (is64) {
			buf.putInt(5);
		}
		putWord(buf, is64, layout.textOff);
		putWord(buf, is64, textAddr(is64)); // p_vaddr
		putWord(buf, is64, textAddr(is64) + PADDR_DELTA); // p_paddr
		putWord(buf, is64, TEXT_SIZE);
		putWord(buf, is64, TEXT_SIZE + 0x10);
		if (!is64) {
			buf.putInt(5);
		}
		putWord(buf, is64, 0x1000);

		for (int i = 0; i < TEXT_SIZE; i++) {
			buf.put((byte) (0x90 + i));
		}

		putSymbol(buf, is64, 0, 0, 0, 0, 0);
		putSymbol(buf, is64, STRTAB.indexOf("helper"), textAddr(is64) + 8, 8, 0x02, 1); // LOCAL FUNC
		putSymbol(buf, is64, STRTAB.indexOf("main"), textAddr(is64), 8, 0x12, 1); // GLOBAL FUNC

		buf.put(STRTAB.getBytes(StandardCharsets.US_ASCII));
		buf.put(SHSTRTAB.getBytes(StandardCharsets.US_ASCII));

		putSection(buf, is64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
		putSection(buf, is64, SHSTRTAB.indexOf(".text"), ElfSectionHeaderConstants.SHT_PROGBITS,
			ElfSectionHeaderConstants.SHF_ALLOC | ElfSectionHeaderConstants.SHF_EXECINSTR,
			textAddr(is64), layout.textOff, TEXT_SIZE, 0, 0, 16, 0);
		putSection(buf, is64, SHSTRTAB.indexOf(".symtab"), ElfSectionHeaderConstants.SHT_SYMTAB,
			0, 0, layout.symtabOff, 3 * symsize, 3, 2, 8, symsize);
		putSection(buf, is64, SHSTRTAB.indexOf(".strtab"), ElfSectionHeaderConstants.SHT_STRTAB,
			0, 0, layout.strtabOff, STRTAB.length(), 0, 0, 1, 0);
		putSection(buf, is64, SHSTRTAB.indexOf(".shstrtab"),
			ElfSectionHeaderConstants.SHT_STRTAB, 0, 0, layout.shstrtabOff, SHSTRTAB.length(), 0,
			0, 1, 0);

		assertEquals(0, buf.remaining());
		return buf.array();
	}

	private ElfHeader parse(byte[] bytes, List<String> errors) throws Exception {
		ElfHeader elf = new ElfHeader(new ByteArrayProvider(bytes), errors::add);
		elf.parse();
		return elf;
	}

	private void checkParsedElf(boolean is64, boolean littleEndian) throws Exception {
		List<String> errors = new ArrayList<>();
		ElfHeader elf = parse(buildElf(is64, littleEndian), errors);
		assertEquals(List.of(), errors);

		assertEquals(is64, elf.is64Bit());
		assertEquals(!is64, elf.is32Bit());
		assertEquals(littleEndian, elf.isLittleEndian());
		assertEquals(!littleEndian, elf.isBigEndian());
		assertEquals(3, elf.e_ident_osabi());
		assertEquals(2, elf.e_ident_abiversion());
		assertEquals(ElfConstants.ET_EXEC, elf.e_type());
		assertTrue(elf.isExecutable());
		assertFalse(elf.isRelocatable());
		assertFalse(elf.isSharedObject());
		assertEquals(is64 ? ElfConstants.EM_X86_64 : ElfConstants.EM_386, elf.e_machine());
		assertEquals(1, elf.e_version());
		assertEquals(entry(is64), elf.e_entry());
		assertEquals(layout.phoff, elf.e_phoff());
		assertEquals(layout.shoff, elf.e_shoff());
		assertEquals(0x1234, elf.e_flags());
		assertEquals(is64 ? 64 : 52, elf.e_ehsize());
		assertEquals(is64 ? 56 : 32, elf.e_phentsize());
		assertEquals(is64 ? 64 : 40, elf.e_shentsize());
		assertEquals(1, elf.getProgramHeaderCount());
		assertEquals(5, elf.getSectionHeaderCount());
		assertEquals(4, elf.e_shstrndx());
		assertEquals(textAddr(is64), elf.getImageBase());

		// Program headers
		ElfProgramHeader[] programHeaders = elf.getProgramHeaders();
		assertEquals(1, programHeaders.length);
		ElfProgramHeader load = programHeaders[0];
		assertEquals(ElfProgramHeaderConstants.PT_LOAD, load.getType());
		assertEquals(layout.textOff, load.getOffset());
		assertEquals(textAddr(is64), load.getVirtualAddress());
		assertEquals(textAddr(is64) + PADDR_DELTA, load.getPhysicalAddress());
		assertEquals(TEXT_SIZE, load.getFileSize());
		assertEquals(TEXT_SIZE + 0x10, load.getMemorySize());
		assertEquals(0x1000, load.getAlign());
		assertTrue(load.isRead());
		assertFalse(load.isWrite());
		assertTrue(load.isExecute());
		assertSame(load, elf.getProgramHeaderAt(textAddr(is64)));
		assertSame(load, elf.getProgramLoadHeaderContaining(textAddr(is64) + TEXT_SIZE + 0xf));
		assertNull(elf.getProgramLoadHeaderContaining(textAddr(is64) + TEXT_SIZE + 0x10));
		assertSame(load, elf.getProgramLoadHeaderContainingFileOffset(layout.textOff + 1));
		assertNull(elf.getProgramLoadHeaderContainingFileOffset(layout.textOff + TEXT_SIZE));
		assertEquals(1, elf.getProgramHeaders(ElfProgramHeaderConstants.PT_LOAD).length);
		assertEquals(0, elf.getProgramHeaders(ElfProgramHeaderConstants.PT_DYNAMIC).length);

		// Section headers
		ElfSectionHeader[] sections = elf.getSections();
		assertEquals(5, sections.length);
		assertEquals("SECTION0", sections[0].getNameAsString()); // unnamed sections get a default name
		assertEquals(".text", sections[1].getNameAsString());
		assertEquals(".symtab", sections[2].getNameAsString());
		assertEquals(".strtab", sections[3].getNameAsString());
		assertEquals(".shstrtab", sections[4].getNameAsString());

		ElfSectionHeader text = elf.getSection(".text");
		assertSame(sections[1], text);
		assertNull(elf.getSection(".data"));
		assertEquals(1, elf.getSectionIndex(text));
		assertEquals(ElfSectionHeaderConstants.SHT_PROGBITS, text.getType());
		assertEquals(textAddr(is64), text.getAddress());
		assertEquals(layout.textOff, text.getOffset());
		assertEquals(TEXT_SIZE, text.getSize());
		assertEquals(16, text.getAddressAlignment());
		assertTrue(text.isAlloc());
		assertTrue(text.isExecutable());
		assertFalse(text.isWritable());
		assertFalse(text.isCompressed());
		assertTrue(elf.isSectionLoaded(text));
		assertFalse(elf.isSectionLoaded(sections[2]));
		assertSame(text, elf.getSectionAt(textAddr(is64)));
		assertSame(text, elf.getSectionLoadHeaderContaining(textAddr(is64) + TEXT_SIZE - 1));
		assertNull(elf.getSectionLoadHeaderContaining(textAddr(is64) + TEXT_SIZE));
		assertEquals(2, elf.getSections(ElfSectionHeaderConstants.SHT_STRTAB).length);

		ByteArrayOutputStream textBytes = new ByteArrayOutputStream();
		text.getRawInputStream().transferTo(textBytes);
		assertEquals(TEXT_SIZE, textBytes.size());
		assertEquals((byte) 0x90, textBytes.toByteArray()[0]);
		assertEquals((byte) 0x9f, textBytes.toByteArray()[TEXT_SIZE - 1]);

		// String and symbol tables
		assertEquals(2, elf.getStringTables().length);
		ElfStringTable strtab = elf.getStringTable(sections[3]);
		assertNotNull(strtab);
		assertEquals(layout.strtabOff, strtab.getFileOffset());
		assertEquals(STRTAB.length(), strtab.getLength());
		assertEquals("helper", strtab.readString(elf.getReader(), STRTAB.indexOf("helper")));

		assertNull(elf.getDynamicSymbolTable());
		assertNull(elf.getDynamicTable());
		ElfSymbolTable[] symbolTables = elf.getSymbolTables();
		assertEquals(1, symbolTables.length);
		ElfSymbolTable symtab = symbolTables[0];
		assertSame(symtab, elf.getSymbolTable(sections[2]));
		assertSame(strtab, symtab.getStringTable());
		assertFalse(symtab.isDynamic());
		assertEquals(3, symtab.getSymbolCount());
		assertEquals(is64 ? 24 : 16, symtab.getEntrySize());
		assertEquals("helper", symtab.getSymbolName(1));

		ElfSymbol helper = symtab.getSymbol(1);
		assertEquals("helper", helper.getNameAsString());
		assertEquals(textAddr(is64) + 8, helper.getValue());
		assertEquals(8, helper.getSize());
		assertEquals(1, helper.getSectionHeaderIndex());
		assertTrue(helper.isFunction());
		assertTrue(helper.isLocal());
		assertFalse(helper.isGlobal());

		ElfSymbol main = symtab.getSymbol(2);
		assertEquals("main", main.getNameAsString());
		assertEquals(textAddr(is64), main.getValue());
		assertTrue(main.isFunction());
		assertTrue(main.isGlobal());
		assertFalse(main.isExternal());
		assertSame(main, symtab.getSymbolAt(textAddr(is64)));
		assertEquals(2, symtab.getSymbolIndex(main));
		assertArrayEquals(new ElfSymbol[] { main }, symtab.getGlobalSymbols());

		assertEquals(0, elf.getRelocationTables().length);
	}

	@Test
	public void testParse64BitLittleEndian() throws Exception {
		checkParsedElf(true, true);
	}

	@Test
	public void testParse32BitLittleEndian() throws Exception {
		checkParsedElf(false, true);
	}

	@Test
	public void testParse64BitBigEndian() throws Exception {
		checkParsedElf(true, false);
	}

	@Test
	public void testParse32BitBigEndian() throws Exception {
		checkParsedElf(false, false);
	}

	@Test
	public void testBadMagic() {
		byte[] bytes = buildElf(true, true);
		bytes[1] = 'X';
		assertThrows(ElfException.class,
			() -> new ElfHeader(new ByteArrayProvider(bytes), null));
	}

	@Test
	public void testTooShort() {
		byte[] bytes = new byte[] { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
		assertThrows(ElfException.class,
			() -> new ElfHeader(new ByteArrayProvider(bytes), null));
	}

	@Test
	public void testUnsupportedClass() {
		byte[] bytes = buildElf(true, true);
		bytes[ElfConstants.EI_CLASS] = 3;
		assertThrows(ElfException.class,
			() -> new ElfHeader(new ByteArrayProvider(bytes), null));
	}

	@Test
	public void testInvalidDataEncodingReadsHeadersAsLittleEndian() throws Exception {
		byte[] bytes = buildElf(true, true);
		bytes[ElfConstants.EI_DATA] = 7;
		List<String> errors = new ArrayList<>();
		ElfHeader elf = new ElfHeader(new ByteArrayProvider(bytes), errors::add);
		assertEquals(entry(true), elf.e_entry());
		assertEquals(1, errors.size());
		assertTrue(errors.get(0).contains("EI_DATA"));
	}

	@Test
	public void testTruncatedSectionHeadersAreReported() throws Exception {
		byte[] full = buildElf(true, true);
		// Drop the last section header and half of the one before it
		byte[] truncated = new byte[full.length - 64 - 32];
		System.arraycopy(full, 0, truncated, 0, truncated.length);

		List<String> errors = new ArrayList<>();
		ElfHeader elf = new ElfHeader(new ByteArrayProvider(truncated), errors::add);
		elf.parseSectionHeaders();

		assertEquals(5, elf.getSections().length);
		assertEquals(1, errors.size());
		assertTrue(errors.get(0), errors.get(0).startsWith("2 of 5 section headers"));
		// Headers past EOF read as zeros
		assertEquals(ElfSectionHeaderConstants.SHT_NULL, elf.getSections()[4].getType());
		assertEquals(0, elf.getSections()[4].getSize());
	}

	@Test
	public void testNoSectionsOrProgramHeaders() throws Exception {
		byte[] full = buildElf(false, true);
		ByteBuffer buf = ByteBuffer.wrap(full).order(ByteOrder.LITTLE_ENDIAN);
		buf.putInt(28, 0); // e_phoff
		buf.putInt(32, 0); // e_shoff
		buf.putShort(44, (short) 0); // e_phnum
		buf.putShort(48, (short) 0); // e_shnum

		List<String> errors = new ArrayList<>();
		ElfHeader elf = parse(full, errors);
		assertEquals(List.of(), errors);
		assertEquals(0, elf.getProgramHeaderCount());
		assertEquals(0, elf.getSectionHeaderCount());
		assertEquals(0, elf.e_shstrndx());
		assertEquals(0, elf.getSections().length);
		assertEquals(0, elf.getSymbolTables().length);
		assertNull(elf.getSection(".text"));
	}
}
