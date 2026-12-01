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
package ghidra.app.util.bin.format.pe;

import static ghidra.app.util.bin.format.pe.PeTestImage.*;
import static org.junit.Assert.*;

import java.io.InputStream;
import java.util.Arrays;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.format.pe.PortableExecutable.SectionLayout;

/**
 * Tests PE header parsing and address translation against a small hand-built image.
 */
public class PortableExecutableTest extends AbstractGenericTest {

	private static PortableExecutable parse(byte[] bytes, SectionLayout layout) throws Exception {
		return new PortableExecutable(new ByteArrayProvider(bytes), layout);
	}

	private void checkHeaders(boolean is64) throws Exception {
		PortableExecutable pe = parse(PeTestImage.build(is64), SectionLayout.FILE);
		assertEquals(FILE_LENGTH, pe.getFileLength());
		assertTrue(pe.getDOSHeader().isDosSignature());
		assertEquals(0, pe.getRichHeader().getSize());

		NTHeader nt = pe.getNTHeader();
		assertNotNull(nt);
		assertFalse(nt.isRVAResoltionSectionAligned());

		FileHeader fileHeader = nt.getFileHeader();
		assertEquals(is64 ? MachineConstants.IMAGE_FILE_MACHINE_AMD64
				: MachineConstants.IMAGE_FILE_MACHINE_I386,
			fileHeader.getMachine());
		assertEquals(2, fileHeader.getNumberOfSections());
		assertEquals(TIMESTAMP, fileHeader.getTimeDateStamp());
		assertEquals(0, fileHeader.getPointerToSymbolTable());
		assertEquals(0, fileHeader.getNumberOfSymbols());
		assertEquals(is64 ? 0xf0 : 0xe0, fileHeader.getSizeOfOptionalHeader());
		assertEquals(E_LFANEW + 4 + FileHeader.IMAGE_SIZEOF_FILE_HEADER + (is64 ? 0xf0 : 0xe0),
			fileHeader.getPointerToSections());
		assertTrue(
			(fileHeader.getCharacteristics() & FileHeader.IMAGE_FILE_EXECUTABLE_IMAGE) != 0);

		OptionalHeader optionalHeader = nt.getOptionalHeader();
		assertEquals(is64, optionalHeader.is64bit());
		assertEquals(14, optionalHeader.getMajorLinkerVersion());
		assertEquals(2, optionalHeader.getMinorLinkerVersion());
		assertEquals(0x200, optionalHeader.getSizeOfCode());
		assertEquals(ENTRY_RVA, optionalHeader.getAddressOfEntryPoint());
		assertEquals(TEXT_RVA, optionalHeader.getBaseOfCode());
		assertEquals(is64 ? IMAGE_BASE_64 : IMAGE_BASE_32, optionalHeader.getImageBase());
		assertEquals(SECTION_ALIGNMENT, optionalHeader.getSectionAlignment());
		assertEquals(FILE_ALIGNMENT, optionalHeader.getFileAlignment());
		assertEquals(6, optionalHeader.getMajorOperatingSystemVersion());
		assertEquals(SIZE_OF_IMAGE, optionalHeader.getSizeOfImage());
		assertEquals(SIZE_OF_HEADERS, optionalHeader.getSizeOfHeaders());
		assertEquals(3, optionalHeader.getSubsystem());
		assertEquals(0x100000, optionalHeader.getSizeOfStackReserve());
		assertEquals(0x1000, optionalHeader.getSizeOfHeapCommit());
		assertEquals(16, optionalHeader.getNumberOfRvaAndSizes());
		assertEquals(16, optionalHeader.getDataDirectories().length);
		assertFalse(optionalHeader.isCLI());

		SectionHeader[] sections = fileHeader.getSectionHeaders();
		assertEquals(2, sections.length);

		SectionHeader text = sections[0];
		assertSame(text, fileHeader.getSectionHeader(0));
		assertSame(text, fileHeader.getSectionHeader(".text"));
		assertEquals(".text", text.getName());
		assertEquals(TEXT_RVA, text.getVirtualAddress());
		assertEquals(RAW_SIZE, text.getSizeOfRawData());
		assertEquals(TEXT_RAW_PTR, text.getPointerToRawData());
		assertEquals(TEXT_CHARACTERISTICS, text.getCharacteristics());
		// The virtual size is grown to cover the larger raw data
		assertEquals(RAW_SIZE, text.getVirtualSize());

		SectionHeader data = sections[1];
		assertSame(data, fileHeader.getSectionHeader(".data"));
		assertEquals(DATA_RVA, data.getVirtualAddress());
		assertEquals(DATA_VIRTUAL_SIZE, data.getVirtualSize());
		assertEquals(RAW_SIZE, data.getSizeOfRawData());
		assertEquals(DATA_RAW_PTR, data.getPointerToRawData());
		assertEquals(DATA_CHARACTERISTICS, data.getCharacteristics());

		assertNull(fileHeader.getSectionHeader(".rsrc"));
		assertNull(fileHeader.getSectionHeader(2));
		assertNull(fileHeader.getSectionHeader(-1));
		assertSame(text, fileHeader.getSectionHeaderContaining(TEXT_RVA));
		assertSame(data, fileHeader.getSectionHeaderContaining(DATA_RVA + DATA_VIRTUAL_SIZE - 1));
		assertNull(fileHeader.getSectionHeaderContaining(0x500));

		try (InputStream textStream = text.getDataStream();
				InputStream dataStream = data.getDataStream()) {
			assertEquals(rawByte(TEXT_RAW_PTR), (byte) textStream.read());
			assertEquals(rawByte(TEXT_RAW_PTR + 1), (byte) textStream.read());
			assertEquals(rawByte(DATA_RAW_PTR), (byte) dataStream.read());
		}

		ByteProvider textProvider = text.getDataByteProvider();
		assertEquals(RAW_SIZE, textProvider.length());
		assertEquals(rawByte(TEXT_RAW_PTR), textProvider.readByte(0));
		assertEquals(rawByte(TEXT_RAW_PTR + RAW_SIZE - 1), textProvider.readByte(RAW_SIZE - 1));

		ByteProvider dataProvider = data.getDataByteProvider();
		assertEquals(RAW_SIZE, dataProvider.length());
		assertEquals(rawByte(DATA_RAW_PTR), dataProvider.readByte(0));
		assertEquals(rawByte(DATA_RAW_PTR + RAW_SIZE - 1), dataProvider.readByte(RAW_SIZE - 1));
		assertNotEquals(textProvider.readByte(0), dataProvider.readByte(0));
	}

	@Test
	public void testHeaders32() throws Exception {
		checkHeaders(false);
	}

	@Test
	public void testHeaders64() throws Exception {
		checkHeaders(true);
	}

	@Test
	public void testRvaToPointerFileLayout() throws Exception {
		NTHeader nt = parse(PeTestImage.build(false), SectionLayout.FILE).getNTHeader();

		assertEquals(TEXT_RAW_PTR, nt.rvaToPointer((long) TEXT_RVA));
		assertEquals(TEXT_RAW_PTR + 0x10, nt.rvaToPointer((long) TEXT_RVA + 0x10));
		assertEquals(TEXT_RAW_PTR + 0x10, nt.rvaToPointer(TEXT_RVA + 0x10));
		assertEquals(TEXT_RAW_PTR + RAW_SIZE - 1, nt.rvaToPointer((long) TEXT_RVA + RAW_SIZE - 1));
		assertEquals(DATA_RAW_PTR + 0x1ff, nt.rvaToPointer((long) DATA_RVA + 0x1ff));

		// Inside .data's virtual range, but past its raw data (zero-filled at load time)
		assertEquals(-1, nt.rvaToPointer((long) DATA_RVA + 0x200));
		// Between sections
		assertEquals(-1, nt.rvaToPointer((long) TEXT_RVA + RAW_SIZE));
		// Headers are not in any section
		assertEquals(-1, nt.rvaToPointer(0x80L));
		assertEquals(-1, nt.rvaToPointer((long) SIZE_OF_IMAGE));
	}

	@Test
	public void testVaToPointer() throws Exception {
		NTHeader nt32 = parse(PeTestImage.build(false), SectionLayout.FILE).getNTHeader();
		assertEquals(TEXT_RAW_PTR + 0x10, nt32.vaToPointer(IMAGE_BASE_32 + TEXT_RVA + 0x10));
		assertEquals(TEXT_RAW_PTR + 0x10, nt32.vaToPointer((int) IMAGE_BASE_32 + TEXT_RVA + 0x10));
		assertEquals(-1, nt32.vaToPointer(IMAGE_BASE_32));

		NTHeader nt64 = parse(PeTestImage.build(true), SectionLayout.FILE).getNTHeader();
		assertEquals(DATA_RAW_PTR + 4, nt64.vaToPointer(IMAGE_BASE_64 + DATA_RVA + 4));
	}

	@Test
	public void testRvaToPointerMemoryLayout() throws Exception {
		NTHeader nt = parse(PeTestImage.build(false), SectionLayout.MEMORY).getNTHeader();
		assertTrue(nt.isRVAResoltionSectionAligned());
		assertEquals(TEXT_RVA + 0x10, nt.rvaToPointer((long) TEXT_RVA + 0x10));
		assertEquals(DATA_RVA + 0x250, nt.rvaToPointer((long) DATA_RVA + 0x250));
	}

	@Test
	public void testCheckPointerAndRva() throws Exception {
		NTHeader nt = parse(PeTestImage.build(false), SectionLayout.FILE).getNTHeader();
		assertTrue(nt.checkPointer(TEXT_RAW_PTR));
		assertTrue(nt.checkPointer(DATA_RAW_PTR + RAW_SIZE)); // end of last section is allowed
		assertFalse(nt.checkPointer(TEXT_RAW_PTR - 1));
		assertFalse(nt.checkPointer(FILE_LENGTH + 1));

		assertTrue(nt.checkRVA(0));
		assertTrue(nt.checkRVA(SIZE_OF_IMAGE));
		assertFalse(nt.checkRVA(SIZE_OF_IMAGE + 1));
		assertFalse(nt.checkRVA(-1));

		NTHeader memoryNt = parse(PeTestImage.build(false), SectionLayout.MEMORY).getNTHeader();
		assertTrue(memoryNt.checkPointer(DATA_RVA + DATA_VIRTUAL_SIZE));
		assertFalse(memoryNt.checkPointer(DATA_RVA + DATA_VIRTUAL_SIZE + 1));
		assertFalse(memoryNt.checkPointer(TEXT_RVA - 1));
	}

	@Test
	public void testSectionRawDataTruncatedByEndOfFile() throws Exception {
		byte[] bytes = Arrays.copyOf(PeTestImage.build(false), DATA_RAW_PTR + 0x80);
		FileHeader fileHeader =
			parse(bytes, SectionLayout.FILE).getNTHeader().getFileHeader();

		SectionHeader data = fileHeader.getSectionHeader(".data");
		assertEquals(0x80, data.getSizeOfRawData());
		assertEquals(DATA_VIRTUAL_SIZE, data.getVirtualSize());
		assertEquals(RAW_SIZE, fileHeader.getSectionHeader(".text").getSizeOfRawData());
	}

	@Test
	public void testSectionStartingPastEndOfFile() throws Exception {
		// File ends exactly where .data starts, and then well before it
		for (int length : new int[] { DATA_RAW_PTR, DATA_RAW_PTR - 0x80 }) {
			byte[] bytes = Arrays.copyOf(PeTestImage.build(false), length);
			NTHeader nt = parse(bytes, SectionLayout.FILE).getNTHeader();

			SectionHeader data = nt.getFileHeader().getSectionHeader(".data");
			assertEquals(DATA_RAW_PTR, data.getPointerToRawData());
			assertEquals(0, data.getSizeOfRawData());
			assertEquals(-1, nt.rvaToPointer((long) DATA_RVA));
			assertEquals(length - TEXT_RAW_PTR,
				nt.getFileHeader().getSectionHeader(".text").getSizeOfRawData());
		}
	}

	@Test
	public void testInvalidNtSignature() throws Exception {
		byte[] bytes = PeTestImage.build(false);
		bytes[E_LFANEW] = 'N';
		PortableExecutable pe = parse(bytes, SectionLayout.FILE);
		assertTrue(pe.getDOSHeader().isDosSignature());
		assertNull(pe.getNTHeader());
	}

	@Test
	public void testNotAnMzFile() throws Exception {
		byte[] bytes = PeTestImage.build(false);
		bytes[0] = 'Z';
		PortableExecutable pe = parse(bytes, SectionLayout.FILE);
		assertFalse(pe.getDOSHeader().isDosSignature());
		assertNull(pe.getNTHeader());
		assertNull(pe.getRichHeader());
	}

	@Test
	public void testNtHeaderOffsetPastEndOfFile() throws Exception {
		byte[] bytes = PeTestImage.build(false);
		bytes[0x3c] = 0;
		bytes[0x3d] = 0x10; // e_lfanew = 0x1000
		// Data directory processing is skipped: it throws a NullPointerException for this input
		PortableExecutable pe =
			new PortableExecutable(new ByteArrayProvider(bytes), SectionLayout.FILE, false, false);
		assertNotNull(pe.getNTHeader());
		assertNull(pe.getNTHeader().getFileHeader());
		assertNull(pe.getNTHeader().getOptionalHeader());
	}

	@Test
	public void testComputeAlignment() {
		assertEquals(0, PortableExecutable.computeAlignment(0, 0x200));
		assertEquals(0x200, PortableExecutable.computeAlignment(1, 0x200));
		assertEquals(0x200, PortableExecutable.computeAlignment(0x200, 0x200));
		assertEquals(0x400, PortableExecutable.computeAlignment(0x201, 0x200));
		assertEquals(0x123, PortableExecutable.computeAlignment(0x123, 0));
		assertEquals(0x123, PortableExecutable.computeAlignment(0x123, 1));
	}
}
