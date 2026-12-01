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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Builds a minimal PE image for tests: DOS header and stub, NT headers, and two sections.
 * <pre>
 *   .text  RVA 0x1000, virtual size 0x100, raw data at 0x200 (0x200 bytes)
 *   .data  RVA 0x2000, virtual size 0x300, raw data at 0x400 (0x200 bytes)
 * </pre>
 */
public class PeTestImage {

	public static final int E_LFANEW = 0x80;
	public static final long IMAGE_BASE_32 = 0x400000L;
	public static final long IMAGE_BASE_64 = 0x140000000L;
	public static final int ENTRY_RVA = 0x1010;
	public static final int SECTION_ALIGNMENT = 0x1000;
	public static final int FILE_ALIGNMENT = 0x200;
	public static final int SIZE_OF_IMAGE = 0x3000;
	public static final int SIZE_OF_HEADERS = 0x200;
	public static final int TIMESTAMP = 0x5f000000;

	public static final int TEXT_RVA = 0x1000;
	public static final int TEXT_VIRTUAL_SIZE = 0x100;
	public static final int TEXT_RAW_PTR = 0x200;
	public static final int DATA_RVA = 0x2000;
	public static final int DATA_VIRTUAL_SIZE = 0x300;
	public static final int DATA_RAW_PTR = 0x400;
	public static final int RAW_SIZE = 0x200;
	public static final int FILE_LENGTH = 0x600;

	public static final int TEXT_CHARACTERISTICS = SectionHeader.IMAGE_SCN_CNT_CODE |
		SectionHeader.IMAGE_SCN_MEM_EXECUTE | SectionHeader.IMAGE_SCN_MEM_READ;
	public static final int DATA_CHARACTERISTICS = SectionHeader.IMAGE_SCN_CNT_INITIALIZED_DATA |
		SectionHeader.IMAGE_SCN_MEM_READ | SectionHeader.IMAGE_SCN_MEM_WRITE;

	private PeTestImage() {
	}

	private static void putSection(ByteBuffer buf, String name, int virtualSize, int rva,
			int rawSize, int rawPtr, int characteristics) {
		byte[] nameBytes = new byte[8];
		byte[] ascii = name.getBytes(StandardCharsets.US_ASCII);
		System.arraycopy(ascii, 0, nameBytes, 0, ascii.length);
		buf.put(nameBytes);
		buf.putInt(virtualSize);
		buf.putInt(rva);
		buf.putInt(rawSize);
		buf.putInt(rawPtr);
		buf.putInt(0); // PointerToRelocations
		buf.putInt(0); // PointerToLinenumbers
		buf.putShort((short) 0);
		buf.putShort((short) 0);
		buf.putInt(characteristics);
	}

	public static byte[] build(boolean is64) {
		ByteBuffer buf = ByteBuffer.allocate(FILE_LENGTH).order(ByteOrder.LITTLE_ENDIAN);

		// DOS header
		buf.putShort((short) 0x5a4d); // e_magic "MZ"
		buf.putShort((short) 0x90); // e_cblp
		buf.putShort((short) 3); // e_cp
		buf.putShort((short) 0); // e_crlc
		buf.putShort((short) 4); // e_cparhdr
		buf.putShort((short) 0); // e_minalloc
		buf.putShort((short) 0xffff); // e_maxalloc
		buf.putShort((short) 0); // e_ss
		buf.putShort((short) 0xb8); // e_sp
		buf.putShort((short) 0); // e_csum
		buf.putShort((short) 0); // e_ip
		buf.putShort((short) 0); // e_cs
		buf.putShort((short) 0x40); // e_lfarlc
		buf.putShort((short) 0); // e_ovno
		buf.position(0x24);
		buf.putShort((short) 0x1122); // e_oemid
		buf.putShort((short) 0x3344); // e_oeminfo
		buf.position(0x3c);
		buf.putInt(E_LFANEW);

		// NT signature and file header
		buf.position(E_LFANEW);
		buf.putInt(0x00004550); // "PE\0\0"
		buf.putShort(is64 ? MachineConstants.IMAGE_FILE_MACHINE_AMD64
				: MachineConstants.IMAGE_FILE_MACHINE_I386);
		buf.putShort((short) 2); // NumberOfSections
		buf.putInt(TIMESTAMP);
		buf.putInt(0); // PointerToSymbolTable
		buf.putInt(0); // NumberOfSymbols
		buf.putShort((short) (is64 ? 0xf0 : 0xe0)); // SizeOfOptionalHeader
		buf.putShort((short) (FileHeader.IMAGE_FILE_EXECUTABLE_IMAGE |
			(is64 ? 0 : FileHeader.IMAGE_FILE_32BIT_MACHINE)));

		// Optional header
		int optionalHeaderStart = buf.position();
		buf.putShort((short) (is64 ? 0x20b : 0x10b));
		buf.put((byte) 14); // MajorLinkerVersion
		buf.put((byte) 2); // MinorLinkerVersion
		buf.putInt(0x200); // SizeOfCode
		buf.putInt(0x200); // SizeOfInitializedData
		buf.putInt(0); // SizeOfUninitializedData
		buf.putInt(ENTRY_RVA);
		buf.putInt(TEXT_RVA); // BaseOfCode
		if (is64) {
			buf.putLong(IMAGE_BASE_64);
		}
		else {
			buf.putInt(DATA_RVA); // BaseOfData
			buf.putInt((int) IMAGE_BASE_32);
		}
		buf.putInt(SECTION_ALIGNMENT);
		buf.putInt(FILE_ALIGNMENT);
		buf.putShort((short) 6); // MajorOperatingSystemVersion
		buf.putShort((short) 0);
		buf.putShort((short) 0); // MajorImageVersion
		buf.putShort((short) 0);
		buf.putShort((short) 6); // MajorSubsystemVersion
		buf.putShort((short) 0);
		buf.putInt(0); // Win32VersionValue
		buf.putInt(SIZE_OF_IMAGE);
		buf.putInt(SIZE_OF_HEADERS);
		buf.putInt(0); // CheckSum
		buf.putShort((short) 3); // Subsystem (console)
		buf.putShort((short) 0); // DllCharacteristics
		for (long value : new long[] { 0x100000, 0x1000, 0x100000, 0x1000 }) { // stack and heap
			if (is64) {
				buf.putLong(value);
			}
			else {
				buf.putInt((int) value);
			}
		}
		buf.putInt(0); // LoaderFlags
		buf.putInt(16); // NumberOfRvaAndSizes
		buf.position(buf.position() + 16 * 8); // empty data directories
		if (buf.position() - optionalHeaderStart != (is64 ? 0xf0 : 0xe0)) {
			throw new AssertionError("Bad optional header size");
		}

		putSection(buf, ".text", TEXT_VIRTUAL_SIZE, TEXT_RVA, RAW_SIZE, TEXT_RAW_PTR,
			TEXT_CHARACTERISTICS);
		putSection(buf, ".data", DATA_VIRTUAL_SIZE, DATA_RVA, RAW_SIZE, DATA_RAW_PTR,
			DATA_CHARACTERISTICS);

		byte[] bytes = buf.array();
		for (int i = TEXT_RAW_PTR; i < FILE_LENGTH; i++) {
			bytes[i] = rawByte(i);
		}
		return bytes;
	}

	/**
	 * Returns the byte stored at the given file offset of a section's raw data. The value 
	 * depends on the whole offset so that the two sections have different contents.
	 * @param fileOffset file offset within the raw data of a section
	 * @return the byte stored there
	 */
	public static byte rawByte(int fileOffset) {
		return (byte) (fileOffset ^ (fileOffset >> 8));
	}
}
