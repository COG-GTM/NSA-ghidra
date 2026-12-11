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
package ghidra.app.plugin.core.debug.service.tracermi;

import static org.junit.Assert.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.SocketChannel;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.plugin.core.debug.gui.AbstractGhidraHeadedDebuggerTest;
import ghidra.debug.api.tracermi.TraceRmiAcceptor;
import ghidra.debug.api.tracermi.TraceRmiConnection;
import ghidra.rmi.trace.TraceRmi.*;

/**
 * Tests that a Trace RMI listener rejects peers that do not present its token
 */
public class TraceRmiAuthenticationTest extends AbstractGhidraHeadedDebuggerTest {
	TraceRmiPlugin traceRmiService;

	@Before
	public void setUpTraceRmi() throws Exception {
		traceRmiService = addPlugin(tool, TraceRmiPlugin.class);
	}

	protected CompletableFuture<TraceRmiConnection> acceptAsync(TraceRmiAcceptor acceptor) {
		return CompletableFuture.supplyAsync(() -> {
			try {
				return acceptor.accept();
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
	}

	/**
	 * Negotiate with the given token, then attempt a nominal request
	 * 
	 * @return the reply to negotiation
	 */
	protected RootMessage negotiate(SocketChannel channel, String token) throws IOException {
		ProtobufSocket<RootMessage> socket = new ProtobufSocket<>(channel, RootMessage::parseFrom);
		TestTraceRmiClient client = new TestTraceRmiClient(channel);
		client.sendNegotiate("Test client", token);
		return socket.recv();
	}

	protected void assertRejected(SocketChannel channel, String token) throws IOException {
		RootMessage reply = negotiate(channel, token);
		assertEquals(RootMessage.MsgCase.ERROR, reply.getMsgCase());
		assertFalse("Rejection must not echo the token",
			reply.getError().getMessage().contains(traceRmiService.getAllAcceptors()
					.iterator()
					.next()
					.getToken()));
		// The handler is removed just after the error reply is sent
		waitForCondition(() -> traceRmiService.getAllConnections().isEmpty());

		// The front end must have closed the socket, so nominal requests cannot be dispatched
		ProtobufSocket<RootMessage> socket = new ProtobufSocket<>(channel, RootMessage::parseFrom);
		try {
			socket.send(RootMessage.newBuilder()
					.setRequestCreateTrace(RequestCreateTrace.newBuilder()
							.setOid(DomObjId.newBuilder().setId(0))
							.setLanguage(Language.newBuilder().setId("Toy:BE:64:default"))
							.setCompiler(Compiler.newBuilder().setId("default"))
							.setPath(FilePath.newBuilder().setPath("test/attacker")))
					.build());
			assertEquals(-1, channel.read(java.nio.ByteBuffer.allocate(4)));
		}
		catch (IOException e) {
			// Connection reset is also acceptable
		}
		assertTrue(traceRmiService.getAllConnections().isEmpty());
		assertTrue(traceManager.getOpenTraces().isEmpty());
	}

	@Test
	public void testTokensAreUniqueAndLong() throws Exception {
		TraceRmiAcceptor a1 = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		TraceRmiAcceptor a2 = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		try {
			assertEquals(64, a1.getToken().length());
			assertNotEquals(a1.getToken(), a2.getToken());
		}
		finally {
			a1.cancel();
			a2.cancel();
		}
	}

	@Test
	public void testAcceptorRejectsMissingToken() throws Exception {
		TraceRmiAcceptor acceptor = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		CompletableFuture<TraceRmiConnection> accepted = acceptAsync(acceptor);
		try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
			assertRejected(channel, null);
		}
		assertFalse(accepted.isDone());
		acceptor.cancel();
	}

	@Test
	public void testAcceptorRejectsWrongToken() throws Exception {
		TraceRmiAcceptor acceptor = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		TraceRmiAcceptor other = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		CompletableFuture<TraceRmiConnection> accepted = acceptAsync(acceptor);
		try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
			assertRejected(channel, "0".repeat(64));
		}
		// A token for a different listener is no good, either
		try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
			assertRejected(channel, other.getToken());
		}
		assertFalse(accepted.isDone());
		acceptor.cancel();
		other.cancel();
	}

	@Test
	public void testAcceptorAcceptsCorrectTokenAfterRejection() throws Exception {
		TraceRmiAcceptor acceptor = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		CompletableFuture<TraceRmiConnection> accepted = acceptAsync(acceptor);
		try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
			assertRejected(channel, null);
		}
		try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
			RootMessage reply = negotiate(channel, acceptor.getToken());
			assertEquals(RootMessage.MsgCase.REPLY_NEGOTIATE, reply.getMsgCase());
			try (TraceRmiConnection connection = accepted.get(5, TimeUnit.SECONDS)) {
				assertEquals("Test client", connection.getDescription());
			}
		}
	}

	@Test
	public void testAcceptorSurvivesInvalidPacketLength() throws Exception {
		TraceRmiAcceptor acceptor = traceRmiService.acceptOne(new InetSocketAddress("127.0.0.1", 0));
		CompletableFuture<TraceRmiConnection> accepted = acceptAsync(acceptor);
		for (int len : new int[] { -1, Integer.MAX_VALUE }) {
			try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
				channel.write(java.nio.ByteBuffer.allocate(4).putInt(len).flip());
				// The front end closes the socket without allocating or dispatching
				assertEquals(-1, channel.read(java.nio.ByteBuffer.allocate(4)));
			}
			catch (IOException e) {
				// Connection reset is also acceptable
			}
		}
		assertFalse(accepted.isDone());
		try (SocketChannel channel = SocketChannel.open(acceptor.getAddress())) {
			RootMessage reply = negotiate(channel, acceptor.getToken());
			assertEquals(RootMessage.MsgCase.REPLY_NEGOTIATE, reply.getMsgCase());
			accepted.get(5, TimeUnit.SECONDS).close();
		}
	}

	@Test
	public void testServerRejectsMissingAndWrongTokenThenAcceptsCorrect() throws Exception {
		traceRmiService.setServerAddress(new InetSocketAddress("127.0.0.1", 0));
		assertNull(traceRmiService.getServerToken());
		traceRmiService.startServer();
		try {
			String token = traceRmiService.getServerToken();
			assertEquals(64, token.length());
			for (String bad : new String[] { null, "", "0".repeat(64),
				token.substring(1), token + "0" }) {
				try (SocketChannel channel =
					SocketChannel.open(traceRmiService.getServerAddress())) {
					RootMessage reply = negotiate(channel, bad);
					assertEquals(RootMessage.MsgCase.ERROR, reply.getMsgCase());
					// The handler is removed just after the error reply is sent
					waitForCondition(() -> traceRmiService.getAllConnections().isEmpty());
				}
			}
			try (SocketChannel channel = SocketChannel.open(traceRmiService.getServerAddress())) {
				RootMessage reply = negotiate(channel, token);
				assertEquals(RootMessage.MsgCase.REPLY_NEGOTIATE, reply.getMsgCase());
				waitForPass(() -> assertEquals(1, traceRmiService.getAllConnections().size()));
			}
		}
		finally {
			traceRmiService.stopServer();
		}
		assertNull(traceRmiService.getServerToken());
	}

	@Test
	public void testServerTokenChangesOnRestart() throws Exception {
		traceRmiService.setServerAddress(new InetSocketAddress("127.0.0.1", 0));
		traceRmiService.startServer();
		String first = traceRmiService.getServerToken();
		traceRmiService.stopServer();
		traceRmiService.startServer();
		try {
			assertNotEquals(first, traceRmiService.getServerToken());
		}
		finally {
			traceRmiService.stopServer();
		}
	}
}
