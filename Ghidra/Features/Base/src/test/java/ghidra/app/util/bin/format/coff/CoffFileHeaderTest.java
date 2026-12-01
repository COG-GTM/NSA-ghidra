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
package ghidra.app.util.bin.format.coff;

import static org.junit.Assert.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.util.task.TaskMonitor;

/**
 * Tests COFF file header, section header and symbol table parsing against a small 
 * hand-built object file.
 */
public class CoffFileHeaderTest extends AbstractGenericTest {

	private static final int HEADER_SIZE = 20;
	private static final int SECTION_SIZE = 40;
	private static final int SYMBOL_SIZE = 18;
	private static final int TEXT_PTR = HEADER_SIZE + 2 * SECTION_SIZE;
	private static final int TEXT_SIZE = 8;
	private static final int SYMBOL_PTR = TEXT_PTR + TEXT_SIZE;
	private static final int SYMBOL_ENTRIES = 4; // 3 symbols + 1 auxiliary entry
	private static final int TIMESTAMP = 0x60000000;
	private static final int AOUT_MAGIC = 0x10b;
	private static final int AOUT_VSTAMP = 0x0203;
	private static final int AOUT_ENTRY = 0x1004;

	private static final String LONG_SECTION_NAME = ".bss_with_a_long_name";
	private static final String LONG_SYMBOL_NAME = "a_symbol_with_a_long_name";
	// String table offsets include the 4-byte length field at the start of the table
	private static final int LONG_SECTION_NAME_OFFSET = 4;
	private static final int LONG_SYMBOL_NAME_OFFSET =
		LONG_SECTION_NAME_OFFSET + LONG_SECTION_NAME.length() + 1;

	private static void putShortName(ByteBuffer buf, String name) {
		byte[] bytes = new byte[8];
		byte[] ascii = name.getBytes(StandardCharsets.US_ASCII);
		System.arraycopy(ascii, 0, bytes, 0, ascii.length);
		buf.put(bytes);
	}

	private static void putLongName(ByteBuffer buf, int stringTableOffset) {
		buf.putInt(0);
		buf.putInt(stringTableOffset);
	}

	private static void putSectionBody(ByteBuffer buf, int addr, int size, int ptr, int flags) {
		buf.putInt(addr); // s_paddr
		buf.putInt(addr); // s_vaddr
		buf.putInt(size);
		buf.putInt(ptr);
		buf.putInt(0); // s_relptr
		buf.putInt(0); // s_lnnoptr
		buf.putShort((short) 0); // s_nreloc
		buf.putShort((short) 0); // s_nlnno
		buf.putInt(flags);
	}

	private static void putSymbolBody(ByteBuffer buf, int value, int section, int type,
			int storageClass, int auxCount) {
		buf.putInt(value);
		buf.putShort((short) section);
		buf.putShort((short) type);
		buf.put((byte) storageClass);
		buf.put((byte) auxCount);
	}

	/**
	 * Builds an i386 COFF object with a .text section, a .bss section whose name lives in the 
	 * string table, and three symbols (one with an auxiliary section record).
	 */
	private static byte[] buildCoff(ByteOrder order, short magic) {
		return buildCoff(order, magic, false);
	}

	/**
	 * Builds the same image as {@link #buildCoff(ByteOrder, short)}, optionally with an a.out
	 * optional header between the file header and the section headers. Everything after the 
	 * file header moves down by the size of the optional header.
	 */
	private static byte[] buildCoff(ByteOrder order, short magic, boolean optionalHeader) {
		int shift = optionalHeader ? AoutHeader.SIZEOF : 0;
		byte[] strings = (LONG_SECTION_NAME + "\0" + LONG_SYMBOL_NAME + "\0")
				.getBytes(StandardCharsets.US_ASCII);
		int stringTablePtr = SYMBOL_PTR + shift + SYMBOL_ENTRIES * SYMBOL_SIZE;
		ByteBuffer buf = ByteBuffer.allocate(stringTablePtr + 4 + strings.length).order(order);

		buf.putShort(magic);
		buf.putShort((short) 2); // f_nscns
		buf.putInt(TIMESTAMP);
		buf.putInt(SYMBOL_PTR + shift);
		buf.putInt(SYMBOL_ENTRIES);
		buf.putShort((short) shift); // f_opthdr
		buf.putShort((short) 0x104); // f_flags

		if (optionalHeader) {
			buf.putShort((short) AOUT_MAGIC);
			buf.putShort((short) AOUT_VSTAMP);
			buf.putInt(TEXT_SIZE); // tsize
			buf.putInt(0); // dsize
			buf.putInt(0x40); // bsize
			buf.putInt(AOUT_ENTRY);
			buf.putInt(0x1000); // text_start
			buf.putInt(0x2000); // data_start
		}

		putShortName(buf, ".text");
		putSectionBody(buf, 0x1000, TEXT_SIZE, TEXT_PTR + shift,
			(int) CoffSectionHeaderFlags.STYP_TEXT);
		putLongName(buf, LONG_SECTION_NAME_OFFSET);
		putSectionBody(buf, 0x2000, 0x40, 0, (int) CoffSectionHeaderFlags.STYP_BSS);

		for (int i = 0; i < TEXT_SIZE; i++) {
			buf.put((byte) (0x90 + i));
		}

		putShortName(buf, ".text");
		putSymbolBody(buf, 0, 1, 0, CoffSymbolStorageClass.C_STAT, 1);
		buf.put(new byte[SYMBOL_SIZE]); // auxiliary section record
		putShortName(buf, "_main");
		putSymbolBody(buf, 4, 1, 0x20, CoffSymbolStorageClass.C_EXT, 0);
		putLongName(buf, LONG_SYMBOL_NAME_OFFSET);
		putSymbolBody(buf, 0x10, 2, 0, CoffSymbolStorageClass.C_EXT, 0);

		buf.putInt(4 + strings.length);
		buf.put(strings);
		return buf.array();
	}

	private static byte[] buildI386Coff() {
		return buildCoff(ByteOrder.LITTLE_ENDIAN, CoffMachineType.IMAGE_FILE_MACHINE_I386);
	}

	@Test
	public void testFileHeader() throws Exception {
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(buildI386Coff()));

		assertTrue(header.isValid());
		assertEquals(CoffMachineType.IMAGE_FILE_MACHINE_I386, header.getMagic());
		assertEquals(CoffMachineType.IMAGE_FILE_MACHINE_I386, header.getMachine());
		assertEquals("332", header.getMachineName());
		assertEquals(2, header.getSectionCount());
		assertEquals(TIMESTAMP, header.getTimestamp());
		assertEquals(SYMBOL_PTR, header.getSymbolTablePointer());
		assertEquals(SYMBOL_ENTRIES, header.getSymbolTableEntries());
		assertEquals(0, header.getOptionalHeaderSize());
		assertEquals(0x104, header.getFlags());
		assertEquals(HEADER_SIZE, header.sizeof());
		assertEquals(0, header.getImageBase(true));
		assertEquals(0, header.getImageBase(false));
		assertThrows(CoffException.class, () -> header.getTargetID());

		// Nothing else is available until parse() is called
		assertTrue(header.getSections().isEmpty());
		assertTrue(header.getSymbols().isEmpty());
		assertNull(header.getOptionalHeader());
	}

	@Test
	public void testParseSections() throws Exception {
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(buildI386Coff()));
		header.parse(TaskMonitor.DUMMY);
		assertNull(header.getOptionalHeader());

		List<CoffSectionHeader> sections = header.getSections();
		assertEquals(2, sections.size());

		CoffSectionHeader text = sections.get(0);
		assertEquals(".text", text.getName());
		assertEquals(0x1000, text.getPhysicalAddress());
		assertEquals(0x1000, text.getVirtualAddress());
		assertEquals(TEXT_PTR, text.getPointerToRawData());
		assertEquals(0, text.getRelocationCount());
		assertEquals(0, text.getLineNumberCount());
		assertEquals(CoffSectionHeaderFlags.STYP_TEXT, text.getFlags());
		assertTrue(text.getRelocations().isEmpty());
		assertTrue(text.getLineNumbers().isEmpty());
		assertTrue(text.isExecutable());
		assertFalse(text.isWritable());
		assertTrue(text.isReadable());
		assertTrue(text.isAllocated());
		assertFalse(text.isInitializedData());
		assertFalse(text.isUninitializedData());
		assertFalse(text.isData());
		assertFalse(text.isGroup());

		CoffSectionHeader bss = sections.get(1);
		assertEquals(LONG_SECTION_NAME, bss.getName());
		assertEquals(0x2000, bss.getVirtualAddress());
		assertEquals(0, bss.getPointerToRawData());
		assertFalse(bss.isExecutable());
		assertTrue(bss.isWritable());
		assertTrue(bss.isUninitializedData());
		assertFalse(bss.isInitializedData());
		assertTrue(bss.isData());

		text.move(0x100);
		assertEquals(0x1100, text.getPhysicalAddress());
		assertEquals(0x1000, text.getVirtualAddress()); // only the physical address moves
	}

	@Test
	public void testParseSectionHeadersOnly() throws Exception {
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(buildI386Coff()));
		header.parseSectionHeaders();

		assertEquals(2, header.getSections().size());
		assertEquals(".text", header.getSections().get(0).getName());
		assertEquals(LONG_SECTION_NAME, header.getSections().get(1).getName());
		assertTrue(header.getSymbols().isEmpty());
	}

	@Test
	public void testParseSymbols() throws Exception {
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(buildI386Coff()));
		header.parse(TaskMonitor.DUMMY);

		List<CoffSymbol> symbols = header.getSymbols();
		assertEquals(3, symbols.size());

		CoffSymbol textSymbol = symbols.get(0);
		assertEquals(".text", textSymbol.getName());
		assertEquals(0, textSymbol.getValue());
		assertEquals(1, textSymbol.getSectionNumber());
		assertEquals(CoffSymbolStorageClass.C_STAT, textSymbol.getStorageClass());
		assertEquals(1, textSymbol.getAuxiliaryCount());
		assertEquals(1, textSymbol.getAuxiliarySymbols().size());
		assertTrue(textSymbol.getAuxiliarySymbols().get(0) instanceof CoffSymbolAuxSection);
		assertTrue(textSymbol.isSection());

		CoffSymbol main = symbols.get(1);
		assertEquals("_main", main.getName());
		assertEquals(4, main.getValue());
		assertEquals(1, main.getSectionNumber());
		assertEquals(CoffSymbolStorageClass.C_EXT, main.getStorageClass());
		assertEquals(CoffSymbolType.T_NULL, main.getBasicType());
		assertEquals(CoffSymbolType.DT_FCN, main.getDerivedType(1));
		assertEquals(0, main.getAuxiliaryCount());
		assertFalse(main.isSection());
		assertThrows(RuntimeException.class, () -> main.getDerivedType(0));
		assertThrows(RuntimeException.class, () -> main.getDerivedType(7));

		CoffSymbol longNamed = symbols.get(2);
		assertEquals(LONG_SYMBOL_NAME, longNamed.getName());
		assertEquals(0x10, longNamed.getValue());
		assertEquals(2, longNamed.getSectionNumber());

		// Symbol table indexes count auxiliary entries
		assertSame(textSymbol, header.getSymbolAtIndex(0));
		assertNull(header.getSymbolAtIndex(1));
		assertSame(main, header.getSymbolAtIndex(2));
		assertSame(longNamed, header.getSymbolAtIndex(3));
		assertNull(header.getSymbolAtIndex(4));

		main.move(0x100);
		assertEquals(0x104, main.getValue());
	}

	@Test
	public void testBigEndianHeaderIsDetected() throws Exception {
		byte[] bytes =
			buildCoff(ByteOrder.BIG_ENDIAN, CoffMachineType.IMAGE_FILE_MACHINE_M68KMAGIC);
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(bytes));
		header.parse(TaskMonitor.DUMMY);

		assertEquals(CoffMachineType.IMAGE_FILE_MACHINE_M68KMAGIC, header.getMagic());
		assertEquals(2, header.getSectionCount());
		assertEquals(SYMBOL_PTR, header.getSymbolTablePointer());
		assertEquals(LONG_SECTION_NAME, header.getSections().get(1).getName());
		assertEquals(3, header.getSymbols().size());
		assertEquals(LONG_SYMBOL_NAME, header.getSymbols().get(2).getName());
	}

	@Test
	public void testParseWithOptionalHeader() throws Exception {
		byte[] bytes =
			buildCoff(ByteOrder.LITTLE_ENDIAN, CoffMachineType.IMAGE_FILE_MACHINE_I386, true);
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(bytes));
		assertEquals(AoutHeader.SIZEOF, header.getOptionalHeaderSize());
		header.parse(TaskMonitor.DUMMY);

		AoutHeader aout = header.getOptionalHeader();
		assertNotNull(aout);
		assertEquals(AOUT_MAGIC, aout.getMagic());
		assertEquals(AOUT_VSTAMP, aout.getVersionStamp());
		assertEquals(TEXT_SIZE, aout.getTextSize());
		assertEquals(0, aout.getInitializedDataSize());
		assertEquals(0x40, aout.getUninitializedDataSize());
		assertEquals(AOUT_ENTRY, aout.getEntry());
		assertEquals(0x1000, aout.getTextStart());
		assertEquals(0x2000, aout.getInitializedDataStart());

		// Section headers and symbols are found after the optional header
		List<CoffSectionHeader> sections = header.getSections();
		assertEquals(2, sections.size());
		assertEquals(".text", sections.get(0).getName());
		assertEquals(TEXT_PTR + AoutHeader.SIZEOF, sections.get(0).getPointerToRawData());
		assertEquals(0x1000, sections.get(0).getVirtualAddress());
		assertEquals(LONG_SECTION_NAME, sections.get(1).getName());
		assertEquals(0x2000, sections.get(1).getVirtualAddress());
		assertEquals(3, header.getSymbols().size());
		assertEquals("_main", header.getSymbols().get(1).getName());
		assertEquals(LONG_SYMBOL_NAME, header.getSymbols().get(2).getName());
	}

	@Test
	public void testImageBaseWithOptionalHeader() throws Exception {
		byte[] bytes = buildI386Coff();
		bytes[16] = 28; // f_opthdr
		CoffFileHeader header = new CoffFileHeader(new ByteArrayProvider(bytes));
		assertEquals(28, header.getOptionalHeaderSize());
		assertEquals(0x80, header.getImageBase(true));
		assertEquals(0, header.getImageBase(false));
	}

	@Test
	public void testUnknownMachineType() {
		byte[] bytes = buildCoff(ByteOrder.LITTLE_ENDIAN, (short) 0x7777);
		assertThrows(CoffException.class, () -> new CoffFileHeader(new ByteArrayProvider(bytes)));
	}

	@Test
	public void testTooShort() {
		byte[] bytes = new byte[HEADER_SIZE];
		bytes[0] = 0x4c;
		bytes[1] = 0x01;
		assertThrows(CoffException.class, () -> new CoffFileHeader(new ByteArrayProvider(bytes)));
	}

	@Test
	public void testAllZeroBytes() {
		assertThrows(CoffException.class,
			() -> new CoffFileHeader(new ByteArrayProvider(new byte[256])));
	}
}
