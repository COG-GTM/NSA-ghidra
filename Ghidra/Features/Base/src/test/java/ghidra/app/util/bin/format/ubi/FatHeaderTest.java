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
package ghidra.app.util.bin.format.ubi;

import static org.junit.Assert.*;

import java.nio.ByteBuffer;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.macho.*;

/**
 * Tests universal binary (fat) header parsing.
 */
public class FatHeaderTest extends AbstractGenericTest {

	private static final int PPC_OFFSET = 0x40;
	private static final int X86_64_OFFSET = 0x80;

	private static byte[] buildFat(int magic, int archCount) throws MachException {
		byte[] ppc = MachHeader.create(MachConstants.MH_MAGIC, CpuTypes.CPU_TYPE_POWERPC, 0,
			MachHeaderFileTypes.MH_EXECUTE, 0, 0, 0, 0);
		byte[] x86_64 = MachHeader.create(MachConstants.MH_MAGIC_64, CpuTypes.CPU_TYPE_X86_64, 3,
			MachHeaderFileTypes.MH_EXECUTE, 0, 0, 0, 0);

		// The fat header is always big endian
		ByteBuffer buf = ByteBuffer.allocate(X86_64_OFFSET + x86_64.length);
		buf.putInt(magic);
		buf.putInt(archCount);

		buf.putInt(CpuTypes.CPU_TYPE_POWERPC);
		buf.putInt(0);
		buf.putInt(PPC_OFFSET);
		buf.putInt(ppc.length);
		buf.putInt(12);

		buf.putInt(CpuTypes.CPU_TYPE_X86_64);
		buf.putInt(3);
		buf.putInt(X86_64_OFFSET);
		buf.putInt(x86_64.length);
		buf.putInt(14);

		buf.position(PPC_OFFSET);
		buf.put(ppc);
		buf.position(X86_64_OFFSET);
		buf.put(x86_64);
		return buf.array();
	}

	@Test
	public void testTwoArchitectures() throws Exception {
		FatHeader fat = new FatHeader(new ByteArrayProvider(buildFat(FatHeader.FAT_MAGIC, 2)));

		assertEquals(FatHeader.FAT_MAGIC, fat.getMagic());
		assertEquals(2, fat.getFatArchitectureCount());
		assertEquals(2, fat.getArchitectures().size());

		FatArch ppc = fat.getArchitectures().get(0);
		assertEquals(CpuTypes.CPU_TYPE_POWERPC, ppc.getCpuType());
		assertEquals(0, ppc.getCpuSubType());
		assertEquals(PPC_OFFSET, ppc.getOffset());
		assertEquals(0x1c, ppc.getSize());
		assertEquals(12, ppc.getAlign());

		FatArch x86_64 = fat.getArchitectures().get(1);
		assertEquals(CpuTypes.CPU_TYPE_X86_64, x86_64.getCpuType());
		assertEquals(3, x86_64.getCpuSubType());
		assertEquals(X86_64_OFFSET, x86_64.getOffset());
		assertEquals(0x20, x86_64.getSize());
		assertEquals(14, x86_64.getAlign());

		assertEquals(2, fat.getMachHeaders().size());
		assertEquals(java.util.List.of((long) PPC_OFFSET, (long) X86_64_OFFSET),
			fat.getMachStarts());
		assertEquals(java.util.List.of(0x1cL, 0x20L), fat.getMachSizes());

		MachHeader ppcHeader = fat.getMachHeaders().get(0);
		assertTrue(ppcHeader.is32bit());
		assertFalse(ppcHeader.isLittleEndian());
		assertEquals(CpuTypes.CPU_TYPE_POWERPC, ppcHeader.getCpuType());

		MachHeader x86_64Header = fat.getMachHeaders().get(1);
		assertFalse(x86_64Header.is32bit());
		assertTrue(x86_64Header.isLittleEndian());
		assertEquals(CpuTypes.CPU_TYPE_X86_64, x86_64Header.getCpuType());
	}

	@Test
	public void testNoArchitectures() throws Exception {
		FatHeader fat = new FatHeader(new ByteArrayProvider(buildFat(FatHeader.FAT_MAGIC, 0)));
		assertEquals(0, fat.getFatArchitectureCount());
		assertTrue(fat.getArchitectures().isEmpty());
		assertTrue(fat.getMachHeaders().isEmpty());
	}

	@Test
	public void testInvalidMagic() {
		assertThrows(UbiException.class,
			() -> new FatHeader(new ByteArrayProvider(buildFat(0xcafed00d, 2))));
	}

	@Test
	public void testUnreasonableArchitectureCount() {
		assertThrows(UbiException.class,
			() -> new FatHeader(new ByteArrayProvider(buildFat(FatHeader.FAT_MAGIC, 0x1001))));
		assertThrows(UbiException.class,
			() -> new FatHeader(new ByteArrayProvider(buildFat(FatHeader.FAT_MAGIC, -1))));
	}

	@Test
	public void testArchitectureThatIsNotMachO() throws Exception {
		byte[] bytes = buildFat(FatHeader.FAT_MAGIC, 2);
		bytes[PPC_OFFSET] = 0;
		assertThrows(MachException.class, () -> new FatHeader(new ByteArrayProvider(bytes)));
	}
}
