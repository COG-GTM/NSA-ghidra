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
package ghidra.framework.store.local;

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.After;
import org.junit.Test;

import ghidra.framework.store.DataFileItem;
import ghidra.framework.store.FileIDFactory;
import utilities.util.FileUtilities;

public class IndexedLocalFileSystemTest extends AbstractLocalFileSystemTest {

	private static final String LEGACY_EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e";

	public IndexedLocalFileSystemTest() {
		super(true);
	}

	@After
	public void cleanupSentinelDirectory() {
		FileUtilities.deleteDir(new File(projectDir.getParentFile(), "other"));
	}

	@Test
	public void testIndexRecovery() throws Exception {

		testFilePaths();

		List<String> names = new ArrayList<>();
		for (String itemName : fs.getItemNames("/a/x/bbb")) {
			names.add(itemName);
		}

		// re-instantiate file-system (index will not have been rewritten)
		// journal will be replayed to build memory-based index

//		IndexedLocalFileSystem.IndexJournal indexJournal =
//			(IndexedLocalFileSystem.IndexJournal) getInstanceField("indexJournal", fs);
		//indexJournal.close();

		fs = LocalFileSystem.getLocalFileSystem(projectDir.getAbsolutePath(), false, false, false,
			true);

		for (String itemName : names) {
			DataFileItem item = (DataFileItem) fs.getItem("/a/x/bbb", itemName);
			assertNotNull(item);
			assertEquals(itemName, item.getName());
			assertEquals("/a/x/bbb", item.getParentPath());
			assertEquals("/a/x/bbb/" + itemName, item.getPathName());
			InputStream is = item.getInputStream();
			assertNotNull(is);
			is.close();
		}

	}

	@Test
	public void testIndexRebuild() throws Exception {

		testFilePaths();

		List<String> names = new ArrayList<>();
		for (String itemName : fs.getItemNames("/a/x/bbb")) {
			names.add(itemName);
		}

		fs.dispose();

		// verify index exists
		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		assertTrue(indexFile.exists());
		File journalFile = new File(projectDir, IndexedLocalFileSystem.JOURNAL_FILE);
		assertTrue(!journalFile.exists());

		// verify that revised property files can facilitate index rebuild

		assertTrue(indexFile.delete());

		// can we still identify it as a Indexed FileSystem ?
		assertTrue(IndexedLocalFileSystem.hasIndexedStructure(projectDir.getAbsolutePath()));

		// reopen filesystem and verify contents after auto-rebuild
		fs = LocalFileSystem.getLocalFileSystem(projectDir.getAbsolutePath(), false, false, false,
			true);

		for (String itemName : names) {
			DataFileItem item = (DataFileItem) fs.getItem("/a/x/bbb", itemName);
			assertNotNull("/a/x/bbb/" + itemName + " not found", item);
			assertEquals(itemName, item.getName());
			assertEquals("/a/x/bbb", item.getParentPath());
			assertEquals("/a/x/bbb/" + itemName, item.getPathName());
			InputStream is = item.getInputStream();
			assertNotNull(is);
			is.close();
		}
	}

	@Test
	public void testCreateRejectsInvalidFileID() throws Exception {
		String invalidFileID = "a\n  ../../other/00/00000000:.ghidra.t";
		try {
			fs.createDatabase("/", "invalidDatabase", invalidFileID, "Database", 4096, "test",
				null);
			fail("Expected invalid database file ID to be rejected");
		}
		catch (IOException e) {
			assertEquals("Invalid file ID", e.getMessage());
		}
		assertNull(fs.getItem("/", "invalidDatabase"));

		try {
			fs.createTextDataItem("/", "invalidText", invalidFileID, "text", "contents", null,
				"test");
			fail("Expected invalid text item file ID to be rejected");
		}
		catch (IOException e) {
			assertEquals("Invalid file ID", e.getMessage());
		}
		assertNull(fs.getItem("/", "invalidText"));

		String validFileID = FileIDFactory.createFileID();
		assertTrue(LocalFileSystem.isValidFileID(validFileID));
		db.buffers.LocalManagedBufferFile validDatabase =
			fs.createDatabase("/", "validDatabase", validFileID, "Database", 4096, "test", null);
		validDatabase.dispose();

		File sentinel = createSentinel();
		fs.dispose();
		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		assertFalse(Files.readAllLines(indexFile.toPath(), StandardCharsets.UTF_8)
				.stream()
				.anyMatch(line -> line.contains("../")));

		reopenFileSystem();
		assertTrue(sentinel.exists());
	}

	@Test
	public void testForgedIndexEntryRejected() throws Exception {
		createNormalTextItem("normalItem");
		fs.dispose();

		File sentinel = createSentinel();
		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		List<String> lines = Files.readAllLines(indexFile.toPath(), StandardCharsets.UTF_8);
		int rootFolderIndex = lines.indexOf("/");
		assertTrue(rootFolderIndex >= 0);
		lines.add(rootFolderIndex + 1,
			IndexedLocalFileSystem.INDEX_ITEM_INDENT + "../../other/00/00000000:.ghidra.t");
		replaceDigest(lines, LEGACY_EMPTY_MD5);
		Files.write(indexFile.toPath(), lines, StandardCharsets.UTF_8);

		reopenFileSystem();
		assertTrue(sentinel.exists());
		assertNotNull(fs.getItem("/", "normalItem"));
		assertFalse(Arrays.asList(fs.getItemNames("/", true)).contains(".ghidra.t"));
	}

	@Test
	public void testForgedJournalEntryRejected() throws Exception {
		createNormalTextItem("normalItem");
		fs.dispose();

		File sentinel = createSentinel();
		File journalFile = new File(projectDir, IndexedLocalFileSystem.JOURNAL_FILE);
		Files.write(journalFile.toPath(),
			Arrays.asList("IADD:../../other/00/00000000:/.ghidra.t"),
			StandardCharsets.UTF_8);

		reopenFileSystem();
		assertTrue(sentinel.exists());
		assertNotNull(fs.getItem("/", "normalItem"));
		assertFalse(Arrays.asList(fs.getItemNames("/", true)).contains(".ghidra.t"));
	}

	@Test
	public void testIndexDigestDetectsTampering() throws Exception {
		createNormalTextItem("originalName");
		fs.dispose();

		File sentinel = createSentinel();
		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		List<String> lines = Files.readAllLines(indexFile.toPath(), StandardCharsets.UTF_8);
		assertNotEquals(LEGACY_EMPTY_MD5, getDigest(lines));

		boolean renamed = false;
		for (int i = 0; i < lines.size(); i++) {
			String line = lines.get(i);
			if (!line.startsWith(IndexedLocalFileSystem.INDEX_ITEM_INDENT)) {
				continue;
			}
			int storageSeparator = line.indexOf(':',
				IndexedLocalFileSystem.INDEX_ITEM_INDENT.length());
			int nameSeparator = line.indexOf(':', storageSeparator + 1);
			String itemName =
				line.substring(storageSeparator + 1, nameSeparator < 0 ? line.length() : nameSeparator);
			if ("originalName".equals(itemName)) {
				String suffix = nameSeparator < 0 ? "" : line.substring(nameSeparator);
				lines.set(i,
					line.substring(0, storageSeparator + 1) + "tamperedName" + suffix);
				renamed = true;
				break;
			}
		}
		assertTrue(renamed);
		Files.write(indexFile.toPath(), lines, StandardCharsets.UTF_8);

		reopenFileSystem();
		assertTrue(sentinel.exists());
		assertNotNull(fs.getItem("/", "originalName"));
		assertNull(fs.getItem("/", "tamperedName"));
	}

	@Test
	public void testLegacyDigestAccepted() throws Exception {
		createNormalTextItem("normalItem");
		fs.createFolder("/a", "emptyFolder");
		fs.dispose();

		File sentinel = createSentinel();
		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		List<String> lines = Files.readAllLines(indexFile.toPath(), StandardCharsets.UTF_8);
		replaceDigest(lines, LEGACY_EMPTY_MD5);
		Files.write(indexFile.toPath(), lines, StandardCharsets.UTF_8);

		reopenFileSystem();
		assertTrue(sentinel.exists());
		assertTrue(fs.folderExists("/a/emptyFolder"));
	}

	@Test
	public void testInvalidFileIDFromIndexDoesNotForceRebuild() throws Exception {
		fs.createFolder("/", "emptyFolder");
		fs.createTextDataItem("/", "legacyIDItem", null, "text", "contents", null, "test");
		fs.dispose();

		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		List<String> lines = Files.readAllLines(indexFile.toPath(), StandardCharsets.UTF_8);
		int itemLineIndex = findIndexItemLineIndex(lines, "legacyIDItem");
		String line = lines.get(itemLineIndex);
		String entry = line.substring(IndexedLocalFileSystem.INDEX_ITEM_INDENT.length());
		int storageSeparator = entry.indexOf(':');
		lines.set(itemLineIndex, line.substring(0,
			IndexedLocalFileSystem.INDEX_ITEM_INDENT.length() + storageSeparator + 1) +
			"legacyIDItem:analysis_42");
		replaceDigest(lines, LEGACY_EMPTY_MD5);
		Files.write(indexFile.toPath(), lines, StandardCharsets.UTF_8);

		reopenFileSystem();
		assertTrue(fs.folderExists("/emptyFolder"));
		assertNotNull(fs.getItem("/", "legacyIDItem"));
		assertNull(fs.getItem("/", "legacyIDItem").getFileID());
	}

	@Test
	public void testRebuildRejectsNonHexPropertyFileWithoutReplacingIndex() throws Exception {
		createNormalTextItem("existingItem");
		fs.dispose();

		File indexFile = new File(projectDir, IndexedLocalFileSystem.INDEX_FILE);
		byte[] originalIndex = Files.readAllBytes(indexFile.toPath());
		List<String> lines = Files.readAllLines(indexFile.toPath(), StandardCharsets.UTF_8);
		String entry = lines.get(findIndexItemLineIndex(lines, "existingItem"))
				.substring(IndexedLocalFileSystem.INDEX_ITEM_INDENT.length());
		int storageSeparator = entry.indexOf(':');
		String storageName = entry.substring(0, storageSeparator);
		File storageDir = new File(projectDir,
			storageName.substring(storageName.length() - 3, storageName.length() - 1));
		assertTrue(storageDir.isDirectory());
		new IndexedPropertyFile(storageDir, "-1234567", "/", "invalidItem").writeState();

		try {
			IndexedV1LocalFileSystem.rebuild(projectDir);
			fail("Expected invalid property file name to be rejected");
		}
		catch (IndexedLocalFileSystem.IndexReadException e) {
			// expected
		}
		assertArrayEquals(originalIndex, Files.readAllBytes(indexFile.toPath()));
	}

	@Test
	public void testRebuildLogsInvalidPropertyFileNameInHiddenDirectory() throws Exception {
		createNormalTextItem("existingItem");
		fs.dispose();

		File hiddenDir = new File(projectDir, ".hidden");
		assertTrue(hiddenDir.mkdir());
		new IndexedPropertyFile(hiddenDir, "zzzzzzzz", "/", "hiddenItem").writeState();

		assertFalse(IndexedV1LocalFileSystem.rebuild(projectDir));
		assertTrue(new File(projectDir, IndexedLocalFileSystem.REBUILD_ERROR_FILE).exists());
	}

	private void createNormalTextItem(String name) throws Exception {
		fs.createTextDataItem("/", name, FileIDFactory.createFileID(), "text", "contents", null,
			"test");
	}

	private File createSentinel() throws IOException {
		File sentinel = new File(projectDir.getParentFile(), "other/00/00000000.prp");
		assertTrue(sentinel.getParentFile().mkdirs() || sentinel.getParentFile().isDirectory());
		new IndexedPropertyFile(sentinel.getParentFile(), "00000000", "/", ".ghidra.t")
				.writeState();
		return sentinel;
	}

	private void reopenFileSystem() throws IOException {
		fs = LocalFileSystem.getLocalFileSystem(projectDir.getAbsolutePath(), false, false, false,
			true);
	}

	private void replaceDigest(List<String> lines, String digest) {
		for (int i = 0; i < lines.size(); i++) {
			if (lines.get(i).startsWith("MD5:")) {
				lines.set(i, "MD5:" + digest);
				return;
			}
		}
		fail("Missing index digest");
	}

	private int findIndexItemLineIndex(List<String> lines, String itemName) {
		for (int i = 0; i < lines.size(); i++) {
			String line = lines.get(i);
			if (!line.startsWith(IndexedLocalFileSystem.INDEX_ITEM_INDENT)) {
				continue;
			}
			String entry = line.substring(IndexedLocalFileSystem.INDEX_ITEM_INDENT.length());
			int storageSeparator = entry.indexOf(':');
			if (storageSeparator < 0) {
				continue;
			}
			int nameSeparator = entry.indexOf(':', storageSeparator + 1);
			String indexedItemName = entry.substring(storageSeparator + 1,
				nameSeparator < 0 ? entry.length() : nameSeparator);
			if (itemName.equals(indexedItemName)) {
				return i;
			}
		}
		fail("Missing index entry for " + itemName);
		return -1;
	}

	private String getDigest(List<String> lines) {
		for (String line : lines) {
			if (line.startsWith("MD5:")) {
				return line.substring("MD5:".length());
			}
		}
		fail("Missing index digest");
		return null;
	}

}
