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
package ghidra.app.util.bin.format.macho;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.macho.commands.*;

/**
 * Tests Mach-O header and segment parsing against small hand-built images.
 */
public class MachHeaderTest extends AbstractGenericTest {

	private static final int HEADER_SIZE_64 = 0x20;
	private static final int SEGMENT_SIZE_64 = 0x48;
	private static final int SECTION_SIZE_64 = 0x50;
	private static final int UUID_SIZE = 0x18;
	private static final int TEXT_OFFSET = 0x200;
	private static final int TEXT_SIZE = 0x10;
	private static final long TEXT_ADDR = 0x100000200L;

	private static void putName(ByteBuffer buf, String name) {
		byte[] bytes = new byte[MachConstants.NAME_LENGTH];
		byte[] nameBytes = name.getBytes(StandardCharsets.US_ASCII);
		System.arraycopy(nameBytes, 0, bytes, 0, nameBytes.length);
		buf.put(bytes);
	}

	/**
	 * Builds a little-endian x86-64 executable with a __PAGEZERO segment, a UUID command and a 
	 * __TEXT segment that contains a single __text section.
	 */
	private static byte[] buildMacho64() {
		int textSegmentSize = SEGMENT_SIZE_64 + SECTION_SIZE_64;
		ByteBuffer buf = ByteBuffer.allocate(TEXT_OFFSET + TEXT_SIZE);
		buf.order(ByteOrder.LITTLE_ENDIAN);

		buf.putInt(MachConstants.MH_MAGIC_64);
		buf.putInt(CpuTypes.CPU_TYPE_X86_64);
		buf.putInt(3); // cpusubtype
		buf.putInt(MachHeaderFileTypes.MH_EXECUTE);
		buf.putInt(3); // ncmds
		buf.putInt(SEGMENT_SIZE_64 + UUID_SIZE + textSegmentSize);
		buf.putInt(0x85); // flags
		buf.putInt(0); // reserved

		buf.putInt(LoadCommandTypes.LC_SEGMENT_64);
		buf.putInt(SEGMENT_SIZE_64);
		putName(buf, "__PAGEZERO");
		buf.putLong(0); // vmaddr
		buf.putLong(0x100000000L); // vmsize
		buf.putLong(0); // fileoff
		buf.putLong(0); // filesize
		buf.putInt(0); // maxprot
		buf.putInt(0); // initprot
		buf.putInt(0); // nsects
		buf.putInt(0); // flags

		// A non-segment command between the segments
		buf.putInt(LoadCommandTypes.LC_UUID);
		buf.putInt(UUID_SIZE);
		for (int i = 0; i < 16; i++) {
			buf.put((byte) (0xa0 + i));
		}

		buf.putInt(LoadCommandTypes.LC_SEGMENT_64);
		buf.putInt(textSegmentSize);
		putName(buf, "__TEXT");
		buf.putLong(0x100000000L);
		buf.putLong(0x1000);
		buf.putLong(0);
		buf.putLong(TEXT_OFFSET + TEXT_SIZE);
		buf.putInt(7);
		buf.putInt(5); // r-x
		buf.putInt(1);
		buf.putInt(0);

		putName(buf, "__text");
		putName(buf, "__TEXT");
		buf.putLong(TEXT_ADDR);
		buf.putLong(TEXT_SIZE);
		buf.putInt(TEXT_OFFSET);
		buf.putInt(4); // align
		buf.putInt(0); // reloff
		buf.putInt(0); // nreloc
		buf.putInt(SectionAttributes.S_ATTR_PURE_INSTRUCTIONS);
		buf.putInt(0);
		buf.putInt(0);
		buf.putInt(0);

		buf.position(TEXT_OFFSET);
		for (int i = 0; i < TEXT_SIZE; i++) {
			buf.put((byte) (0xc0 + i));
		}
		return buf.array();
	}

	@Test
	public void testIsMachHeader() {
		assertTrue(MachHeader.isMachHeader(new ByteArrayProvider(buildMacho64())));
		assertFalse(MachHeader.isMachHeader(new ByteArrayProvider(new byte[64])));
		// A lone magic number is not enough
		assertFalse(MachHeader.isMachHeader(
			new ByteArrayProvider(new byte[] { (byte) 0xfe, (byte) 0xed, (byte) 0xfa, (byte) 0xce })));
		assertFalse(MachHeader.isMachHeader(new ByteArrayProvider(new byte[0])));
	}

	@Test
	public void testInvalidMagic() {
		byte[] bytes = buildMacho64();
		bytes[0] = 0;
		assertThrows(MachException.class, () -> new MachHeader(new ByteArrayProvider(bytes)));
	}

	@Test
	public void testHeader64LittleEndian() throws Exception {
		MachHeader header = new MachHeader(new ByteArrayProvider(buildMacho64()));

		assertTrue(header.isLittleEndian());
		assertFalse(header.is32bit());
		assertEquals(8, header.getAddressSize());
		assertEquals(CpuTypes.CPU_TYPE_X86_64, header.getCpuType());
		assertEquals(3, header.getCpuSubType());
		assertEquals(MachHeaderFileTypes.MH_EXECUTE, header.getFileType());
		assertEquals(3, header.getNumberOfCommands());
		assertEquals(2 * SEGMENT_SIZE_64 + SECTION_SIZE_64 + UUID_SIZE,
			header.getSizeOfCommands());
		assertEquals(0x85, header.getFlags());
		assertEquals(0, header.getReserved());
		assertEquals(HEADER_SIZE_64, header.getSize());
		assertEquals(0, header.getStartIndex());
		assertEquals(0, header.getStartIndexInProvider());

		// Nothing is available until the load commands are parsed
		assertTrue(header.getLoadCommands().isEmpty());
		assertNull(header.getSegment("__TEXT"));
	}

	@Test
	public void testParseSegmentsAndSections() throws Exception {
		MachHeader header = new MachHeader(new ByteArrayProvider(buildMacho64())).parse();
		assertSame(header, header.parse());

		// Segments are parsed before all other commands, regardless of file order
		List<LoadCommand> commands = header.getLoadCommands();
		assertEquals(3, commands.size());
		assertEquals(LoadCommandTypes.LC_SEGMENT_64, commands.get(0).getCommandType());
		assertEquals(LoadCommandTypes.LC_SEGMENT_64, commands.get(1).getCommandType());
		assertEquals(LoadCommandTypes.LC_UUID, commands.get(2).getCommandType());
		assertEquals(1, header.getLoadCommands(UuidCommand.class).size());
		UuidCommand uuid = header.getFirstLoadCommand(UuidCommand.class);
		assertEquals(16, uuid.getUUID().length);
		assertEquals((byte) 0xa0, uuid.getUUID()[0]);
		assertEquals((byte) 0xaf, uuid.getUUID()[15]);
		List<SegmentCommand> segments = header.getAllSegments();
		assertEquals(2, segments.size());
		assertEquals(segments, header.getLoadCommands(SegmentCommand.class));
		assertSame(segments.get(0), header.getFirstLoadCommand(SegmentCommand.class));
		assertNull(header.getFirstLoadCommand(SymbolTableCommand.class));

		SegmentCommand pageZero = header.getSegment("__PAGEZERO");
		assertSame(segments.get(0), pageZero);
		assertEquals(0, pageZero.getVMaddress());
		assertEquals(0x100000000L, pageZero.getVMsize());
		assertEquals(0, pageZero.getNumberOfSections());
		assertFalse(pageZero.isRead());
		assertFalse(pageZero.isWrite());
		assertFalse(pageZero.isExecute());
		assertTrue(pageZero.contains(0xffffffffL));
		assertFalse(pageZero.contains(0x100000000L));

		SegmentCommand text = header.getSegment("__TEXT");
		assertEquals(LoadCommandTypes.LC_SEGMENT_64, text.getCommandType());
		assertEquals(SEGMENT_SIZE_64 + SECTION_SIZE_64, text.getCommandSize());
		assertFalse(text.is32bit());
		assertEquals(0x100000000L, text.getVMaddress());
		assertEquals(0x1000, text.getVMsize());
		assertEquals(0, text.getFileOffset());
		assertEquals(TEXT_OFFSET + TEXT_SIZE, text.getFileSize());
		assertEquals(7, text.getMaxProtection());
		assertEquals(5, text.getInitProtection());
		assertTrue(text.isRead());
		assertFalse(text.isWrite());
		assertTrue(text.isExecute());
		assertFalse(text.isAppleProtected());
		assertEquals(1, text.getNumberOfSections());
		assertNull(header.getSegment("__DATA"));

		assertEquals(1, header.getAllSections().size());
		Section section = header.getSection("__TEXT", "__text");
		assertSame(section, header.getAllSections().get(0));
		assertSame(section, text.getSectionByName("__text"));
		assertNull(text.getSectionByName("__const"));
		assertNull(header.getSection("__DATA", "__text"));
		assertEquals("__text", section.getSectionName());
		assertEquals("__TEXT", section.getSegmentName());
		assertEquals(TEXT_ADDR, section.getAddress());
		assertEquals(TEXT_SIZE, section.getSize());
		assertEquals(TEXT_OFFSET, section.getOffset());
		assertEquals(4, section.getAlign());
		assertEquals(0, section.getNumberOfRelocations());
		assertTrue(section.getRelocations().isEmpty());
		assertEquals(SectionAttributes.S_ATTR_PURE_INSTRUCTIONS, section.getAttributes());
		assertEquals(SectionTypes.S_REGULAR, section.getType());
		assertTrue(section.isRead());
		assertFalse(section.isWrite());
		assertTrue(section.isExecute());
		assertTrue(section.contains(TEXT_ADDR + TEXT_SIZE - 1));
		assertFalse(section.contains(TEXT_ADDR + TEXT_SIZE));

		ByteArrayOutputStream data = new ByteArrayOutputStream();
		section.getDataStream(header).transferTo(data);
		assertEquals(TEXT_SIZE, data.size());
		assertEquals((byte) 0xc0, data.toByteArray()[0]);
		assertEquals((byte) 0xcf, data.toByteArray()[TEXT_SIZE - 1]);
	}

	@Test
	public void testParseSegmentsOnly() throws Exception {
		MachHeader header = new MachHeader(new ByteArrayProvider(buildMacho64()));
		List<SegmentCommand> segments = header.parseSegments();
		assertEquals(2, segments.size());
		assertEquals("__PAGEZERO", segments.get(0).getSegmentName());
		assertEquals("__TEXT", segments.get(1).getSegmentName());
		assertEquals(1, segments.get(1).getSections().size());
	}

	@Test
	public void testParseAndCheck() throws Exception {
		MachHeader header = new MachHeader(new ByteArrayProvider(buildMacho64()));
		assertTrue(header.parseAndCheck(LoadCommandTypes.LC_SEGMENT_64));
		assertTrue(header.parseAndCheck(LoadCommandTypes.LC_UUID)); // not the first command
		assertFalse(header.parseAndCheck(LoadCommandTypes.LC_SYMTAB));
	}

	@Test
	public void testHeaderAtNonZeroOffset() throws Exception {
		byte[] macho = buildMacho64();
		int start = 0x30;
		byte[] bytes = new byte[start + macho.length];
		System.arraycopy(macho, 0, bytes, start, macho.length);

		MachHeader header = new MachHeader(new ByteArrayProvider(bytes), start).parse();
		assertEquals(start, header.getStartIndex());
		assertEquals(start, header.getStartIndexInProvider());
		assertEquals(2, header.getAllSegments().size());
		assertEquals("__TEXT", header.getAllSegments().get(1).getSegmentName());

		// Section offsets are relative to the start of the header
		Section section = header.getAllSections().get(0);
		assertEquals(TEXT_OFFSET, section.getOffset());
		try (InputStream stream = section.getDataStream(header)) {
			assertEquals((byte) 0xc0, (byte) stream.read());
			assertEquals((byte) 0xc1, (byte) stream.read());
		}

		// Absolute indexing keeps the start index at 0, but still reads the header at the offset
		header = new MachHeader(new ByteArrayProvider(bytes), start, false);
		assertEquals(0, header.getStartIndex());
		assertEquals(start, header.getStartIndexInProvider());
		assertEquals(CpuTypes.CPU_TYPE_X86_64, header.getCpuType());
	}

	@Test
	public void testCreatedBigEndian32BitHeaderRoundTrips() throws Exception {
		int magic = MachConstants.MH_MAGIC;
		byte[] segment = SegmentCommand.create(magic, "__DATA", 0x2000, 0x1000, 0x400, 0x200, 7, 3,
			SegmentConstants.FLAG_APPLE_PROTECTED);
		assertEquals(SegmentCommand.size(magic), segment.length);
		byte[] headerBytes = MachHeader.create(magic, CpuTypes.CPU_TYPE_POWERPC, 0,
			MachHeaderFileTypes.MH_EXECUTE, 1, segment.length, 0x1, 0x55);
		assertEquals(0x1c, headerBytes.length);

		byte[] bytes = new byte[headerBytes.length + segment.length];
		System.arraycopy(headerBytes, 0, bytes, 0, headerBytes.length);
		System.arraycopy(segment, 0, bytes, headerBytes.length, segment.length);

		MachHeader header = new MachHeader(new ByteArrayProvider(bytes)).parse();
		assertEquals(MachConstants.MH_MAGIC, header.getMagic());
		assertFalse(header.isLittleEndian());
		assertTrue(header.is32bit());
		assertEquals(4, header.getAddressSize());
		assertEquals(CpuTypes.CPU_TYPE_POWERPC, header.getCpuType());
		assertEquals(1, header.getNumberOfCommands());
		assertEquals(0x1c, header.getSize());
		assertThrows(MachException.class, () -> header.getReserved());

		SegmentCommand data = header.getSegment("__DATA");
		assertNotNull(data);
		assertTrue(data.is32bit());
		assertEquals(LoadCommandTypes.LC_SEGMENT, data.getCommandType());
		assertEquals(0x2000, data.getVMaddress());
		assertEquals(0x1000, data.getVMsize());
		assertEquals(0x400, data.getFileOffset());
		assertEquals(0x200, data.getFileSize());
		assertEquals(7, data.getMaxProtection());
		assertEquals(3, data.getInitProtection());
		assertTrue(data.isRead());
		assertTrue(data.isWrite());
		assertFalse(data.isExecute());
		assertTrue(data.isAppleProtected());
		assertTrue(data.getSections().isEmpty());
	}

	@Test
	public void testCreateRejectsBadArguments() {
		assertThrows(MachException.class,
			() -> MachHeader.create(0x12345678, 0, 0, 0, 0, 0, 0, 0));
		assertThrows(MachException.class, () -> SegmentCommand.size(0x12345678));
		assertThrows(MachException.class, () -> SegmentCommand.create(MachConstants.MH_MAGIC,
			"__SEGMENT_NAME_TOO_LONG", 0, 0, 0, 0, 0, 0, 0));
	}
}
