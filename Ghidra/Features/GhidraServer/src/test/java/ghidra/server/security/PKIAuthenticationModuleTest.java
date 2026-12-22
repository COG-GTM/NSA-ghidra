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
package ghidra.server.security;

import static org.junit.Assert.*;

import java.io.File;
import java.nio.file.Files;
import java.security.KeyStore.PrivateKeyEntry;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Arrays;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.login.FailedLoginException;
import javax.security.auth.x500.X500Principal;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.framework.remote.GhidraPrincipal;
import ghidra.framework.remote.SignatureCallback;
import ghidra.net.DefaultKeyManagerFactory;
import ghidra.net.DefaultSSLContextInitializer;
import ghidra.net.DefaultTrustManagerFactory;
import ghidra.net.PKIUtils;
import ghidra.server.RepositoryManager;
import ghidra.server.UserManager;
import utilities.util.FileUtilities;

public class PKIAuthenticationModuleTest extends AbstractGenericTest {

	private static final String ALICE_DN = "CN=Alice, O=Ghidra, OU=Test, C=US";
	private static final String MALLORY_DN = "CN=Mallory, O=Ghidra, OU=Test, C=US";
	private static final String CA_DN = "CN=Test CA, O=Ghidra, OU=Test, C=US";
	private static final String SERVER_DN = "CN=Test Server, O=Ghidra, OU=Test, C=US";

	private File tempDir;
	private String previousCACertsPath;
	private String previousKeyStorePath;
	private PrivateKeyEntry aliceEntry;
	private PrivateKeyEntry malloryEntry;
	private X509Certificate[] aliceChain;
	private RepositoryManager mgr;
	private PKIAuthenticationModule module;
	private Subject subject;

	@Before
	public void setUp() throws Exception {
		previousCACertsPath =
			System.getProperty(DefaultTrustManagerFactory.GHIDRA_CACERTS_PATH_PROPERTY);
		previousKeyStorePath = System.getProperty(DefaultKeyManagerFactory.KEYSTORE_PATH_PROPERTY);

		tempDir = Files.createTempDirectory("PKIAuthenticationModuleTest").toFile();
		File rootDir = new File(tempDir, "server");
		assertTrue(rootDir.mkdir());

		PrivateKeyEntry caEntry = PKIUtils.createKeyEntry("test-CA", CA_DN, 2, null, null,
			"PKCS12", null, "test-password".toCharArray());
		File caFile = new File(tempDir, "ca.crt");
		PKIUtils.exportX509Certificates(caEntry.getCertificateChain(), caFile);

		System.setProperty(DefaultTrustManagerFactory.GHIDRA_CACERTS_PATH_PROPERTY,
			caFile.getAbsolutePath());
		System.clearProperty(DefaultKeyManagerFactory.KEYSTORE_PATH_PROPERTY);
		DefaultKeyManagerFactory.setDefaultIdentity(new X500Principal(SERVER_DN));
		assertTrue(DefaultSSLContextInitializer.initialize(true));
		assertTrue(DefaultKeyManagerFactory.initialize());

		aliceEntry = PKIUtils.createKeyEntry("alice", ALICE_DN, 2, caEntry, null, "PKCS12", null,
			"test-password".toCharArray());
		malloryEntry = PKIUtils.createKeyEntry("mallory", MALLORY_DN, 2, caEntry, null, "PKCS12",
			null, "test-password".toCharArray());
		aliceChain = getCertificateChain(aliceEntry);

		mgr = new RepositoryManager(rootDir, false, 0, false);
		UserManager userManager = mgr.getUserManager();
		userManager.addUser("alice", new X500Principal(ALICE_DN));
		userManager.addUser("mallory", new X500Principal(MALLORY_DN));

		module = new PKIAuthenticationModule(false);
		subject = new Subject();
		subject.getPrincipals().add(new GhidraPrincipal("mallory"));
	}

	@After
	public void tearDown() throws Exception {
		if (mgr != null) {
			mgr.dispose();
		}
		DefaultKeyManagerFactory.setDefaultIdentity(null);
		restoreProperty(DefaultTrustManagerFactory.GHIDRA_CACERTS_PATH_PROPERTY,
			previousCACertsPath);
		restoreProperty(DefaultKeyManagerFactory.KEYSTORE_PATH_PROPERTY, previousKeyStorePath);
		DefaultSSLContextInitializer.initialize(true);
		if (tempDir != null) {
			FileUtilities.deleteDir(tempDir);
		}
	}

	@Test
	public void testUnsignedCallbackRejected() throws Exception {
		SignatureCallback sigCb = getSignatureCallback();
		sigCb.sign(aliceChain, null);

		assertAuthenticationFails(sigCb, "PKI signature not provided");
	}

	@Test
	public void testEmptySignatureRejected() throws Exception {
		SignatureCallback sigCb = getSignatureCallback();
		sigCb.sign(aliceChain, new byte[0]);

		assertAuthenticationFails(sigCb, "PKI signature not provided");
	}

	@Test
	public void testSignatureFromOtherKeyRejected() throws Exception {
		SignatureCallback sigCb = getSignatureCallback();
		sigCb.sign(aliceChain, signToken(sigCb, malloryEntry));

		assertAuthenticationFails(sigCb, "Incorrect signature");
	}

	@Test
	public void testSignedCallbackAccepted() throws Exception {
		SignatureCallback sigCb = getSignatureCallback();
		sigCb.sign(aliceChain, signToken(sigCb, aliceEntry));

		assertEquals("alice", module.authenticate(mgr.getUserManager(), subject,
			new Callback[] { sigCb }));
	}

	private SignatureCallback getSignatureCallback() {
		return (SignatureCallback) module.getAuthenticationCallbacks()[0];
	}

	private byte[] signToken(SignatureCallback sigCb, PrivateKeyEntry keyEntry) throws Exception {
		Signature signature = Signature.getInstance(aliceChain[0].getSigAlgName());
		signature.initSign(keyEntry.getPrivateKey());
		signature.update(sigCb.getToken());
		return signature.sign();
	}

	private void assertAuthenticationFails(SignatureCallback sigCb, String expectedMessage)
			throws Exception {
		try {
			module.authenticate(mgr.getUserManager(), subject, new Callback[] { sigCb });
			fail("Expected FailedLoginException");
		}
		catch (FailedLoginException e) {
			assertEquals(expectedMessage, e.getMessage());
		}
	}

	private X509Certificate[] getCertificateChain(PrivateKeyEntry keyEntry) {
		return Arrays.stream(keyEntry.getCertificateChain())
				.map(X509Certificate.class::cast)
				.toArray(X509Certificate[]::new);
	}

	private void restoreProperty(String propertyName, String value) {
		if (value == null) {
			System.clearProperty(propertyName);
		}
		else {
			System.setProperty(propertyName, value);
		}
	}
}
