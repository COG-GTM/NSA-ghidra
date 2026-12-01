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
package ghidra.app.util.bin.format.mz;

import static org.junit.Assert.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.pe.PeTestImage;

/**
 * Tests DOS (MZ) header parsing.
 */
public class DOSHeaderTest extends AbstractGenericTest {

	private static BinaryReader reader(byte[] bytes) {
		return new BinaryReader(new ByteArrayProvider(bytes), true);
	}

	@Test
	public void testOldHeaderFields() throws Exception {
		OldDOSHeader header = new OldDOSHeader(reader(PeTestImage.build(false)));

		assertTrue(header.isDosSignature());
		assertEquals(OldDOSHeader.IMAGE_DOS_SIGNATURE, header.e_magic());
		assertEquals(0x90, header.e_cblp());
		assertEquals(3, header.e_cp());
		assertEquals(0, header.e_crlc());
		assertEquals(4, header.e_cparhdr());
		assertEquals(0, header.e_minalloc());
		assertEquals((short) 0xffff, header.e_maxalloc());
		assertEquals(0, header.e_ss());
		assertEquals(0xb8, header.e_sp());
		assertEquals(0, header.e_csum());
		assertEquals(0, header.e_ip());
		assertEquals(0, header.e_cs());
		assertEquals(0x40, header.e_lfarlc());
		assertEquals(0, header.e_ovno());
		assertEquals("x86", header.getProcessorName());
		assertFalse(header.hasNewExeHeader());
		assertFalse(header.hasPeHeader());
	}

	@Test
	public void testHeaderWithPe() throws Exception {
		DOSHeader header = new DOSHeader(reader(PeTestImage.build(false)));

		assertTrue(header.isDosSignature());
		assertEquals(0x1122, header.e_oemid());
		assertEquals(0x3344, header.e_oeminfo());
		assertEquals(4, header.e_res().length);
		assertEquals(10, header.e_res2().length);
		assertEquals(PeTestImage.E_LFANEW, header.e_lfanew());
		assertEquals(PeTestImage.E_LFANEW - DOSHeader.SIZEOF_DOS_HEADER, header.getProgramLen());
		assertTrue(header.hasPeHeader());
		// e_lfarlc is 0x40, but there is no NE signature at e_lfanew
		assertFalse(header.hasNewExeHeader());
	}

	@Test
	public void testHeaderWithNe() throws Exception {
		// Replace the PE headers with a minimal NE header: no segments, resources or modules, 
		// and every table offset pointing at zero bytes
		byte[] bytes = Arrays.copyOf(PeTestImage.build(false), 0x200);
		Arrays.fill(bytes, PeTestImage.E_LFANEW, bytes.length, (byte) 0);
		ByteBuffer ne = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		int base = PeTestImage.E_LFANEW;
		ne.put(base, (byte) 'N').put(base + 1, (byte) 'E');
		ne.putShort(base + 0x04, (short) 0x40); // ne_enttab
		ne.putShort(base + 0x22, (short) 0x40); // ne_segtab
		ne.putShort(base + 0x24, (short) 0x40); // ne_rsrctab
		ne.putShort(base + 0x26, (short) 0x40); // ne_restab
		ne.putShort(base + 0x28, (short) 0x40); // ne_modtab
		ne.putShort(base + 0x2a, (short) 0x40); // ne_imptab
		ne.putInt(base + 0x2c, base + 0x40); // ne_nrestab is a file offset

		DOSHeader header = new DOSHeader(reader(bytes));
		assertTrue(header.isDosSignature());
		assertEquals(0x40, header.e_lfarlc());
		assertTrue(header.hasNewExeHeader());
		assertFalse(header.hasPeHeader());

		// Without e_lfarlc == 0x40 the NE header is not looked for
		bytes[0x18] = 0x1c;
		assertFalse(new DOSHeader(reader(bytes)).hasNewExeHeader());
	}

	@Test
	public void testDecrementStub() throws Exception {
		DOSHeader header = new DOSHeader(reader(PeTestImage.build(false)));
		header.decrementStub(0x60);
		assertEquals(0x20, header.getProgramLen());
		header.decrementStub(DOSHeader.SIZEOF_DOS_HEADER);
		assertEquals(0, header.getProgramLen());
	}

	@Test
	public void testNotDosSignature() throws Exception {
		byte[] bytes = PeTestImage.build(false);
		bytes[1] = 'X';
		DOSHeader header = new DOSHeader(reader(bytes));

		assertFalse(header.isDosSignature());
		assertEquals(0, header.e_lfanew());
		assertEquals(0, header.getProgramLen());
	}

	@Test
	public void testPlainDosExecutable() throws Exception {
		// MZ header followed by nothing that looks like a PE or NE header
		byte[] bytes = Arrays.copyOf(PeTestImage.build(false), 0x200);
		Arrays.fill(bytes, PeTestImage.E_LFANEW, bytes.length, (byte) 0);
		DOSHeader header = new DOSHeader(reader(bytes));

		assertTrue(header.isDosSignature());
		assertFalse(header.hasPeHeader());
		assertFalse(header.hasNewExeHeader());
	}

	@Test
	public void testNegativeNewHeaderOffset() throws Exception {
		byte[] bytes = PeTestImage.build(false);
		Arrays.fill(bytes, 0x3c, 0x40, (byte) 0xff); // e_lfanew = -1
		DOSHeader header = new DOSHeader(reader(bytes));

		assertEquals(-1, header.e_lfanew());
		assertEquals(0, header.getProgramLen());
		assertFalse(header.hasPeHeader());
		assertFalse(header.hasNewExeHeader());
	}

	@Test
	public void testHugeNewHeaderOffset() throws Exception {
		byte[] bytes = PeTestImage.build(false);
		bytes[0x3c] = 0;
		bytes[0x3d] = 0;
		bytes[0x3e] = 0;
		bytes[0x3f] = 0x7f; // e_lfanew = 0x7f000000
		DOSHeader header = new DOSHeader(reader(bytes));

		assertEquals(0x7f000000, header.e_lfanew());
		assertEquals(0, header.getProgramLen());
		assertFalse(header.hasPeHeader());
		assertFalse(header.hasNewExeHeader());
	}
}
