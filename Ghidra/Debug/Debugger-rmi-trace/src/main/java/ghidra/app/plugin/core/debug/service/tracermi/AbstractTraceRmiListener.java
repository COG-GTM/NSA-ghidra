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

import java.io.IOException;
import java.net.*;
import java.security.SecureRandom;
import java.util.HexFormat;

import org.apache.commons.lang3.StringUtils;

import ghidra.debug.api.tracermi.TraceRmiAcceptor;
import ghidra.debug.api.tracermi.TraceRmiError;
import ghidra.debug.api.tracermi.TraceRmiServiceListener.ConnectMode;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;

public abstract class AbstractTraceRmiListener {
	/**
	 * How long an accepted client has to complete negotiation before it is dropped
	 */
	protected static final int NEGOTIATE_TIMEOUT_MILLIS = 10_000;

	protected final TraceRmiPlugin plugin;
	protected final SocketAddress address;

	/**
	 * The secret a client must present during negotiation. It is unique to this listener.
	 */
	private final String token = generateToken();

	protected ServerSocket socket;

	public AbstractTraceRmiListener(TraceRmiPlugin plugin, SocketAddress address) {
		this.plugin = plugin;
		this.address = address;
	}

	private static String generateToken() {
		byte[] bytes = new byte[32];
		new SecureRandom().nextBytes(bytes);
		return HexFormat.of().formatHex(bytes);
	}

	/**
	 * Get the token a client must present to this listener during negotiation
	 * 
	 * @return the token
	 */
	public String getToken() {
		return token;
	}

	protected abstract void bind() throws IOException;

	public void start() throws IOException {
		socket = new ServerSocket();
		bind();
		startServiceLoop();
	}

	protected abstract void startServiceLoop();

	public void setTimeout(int millis) throws SocketException {
		socket.setSoTimeout(millis);
	}

	protected abstract ConnectMode getConnectMode();

	/**
	 * Accept a connection and handle its requests.
	 * 
	 * <p>
	 * A connection whose negotiation fails, e.g., because it did not present this listener's
	 * token, is closed, and this continues waiting for another.
	 * 
	 * <p>
	 * This launches a new thread to handle the requests. The thread remains alive until the socket
	 * is closed by either side.
	 * 
	 * @return the handler
	 * @throws IOException on error
	 * @throws CancelledException if the accept is cancelled
	 */
	@SuppressWarnings("resource")
	protected TraceRmiHandler doAccept(TraceRmiAcceptor acceptor) throws IOException {
		while (true) {
			Socket client = socket.accept();
			SocketAddress remote = client.getRemoteSocketAddress();
			TraceRmiHandler handler;
			try {
				client.setSoTimeout(NEGOTIATE_TIMEOUT_MILLIS);
				handler = new TraceRmiHandler(plugin, client, token);
				client.setSoTimeout(0);
			}
			catch (RuntimeException | IOException e) {
				// Whatever an unauthenticated peer provokes must not stop the listener
				// The message may quote the peer's request, so bound what reaches the log
				Msg.warn(this, "Rejected Trace RMI connection from " + remote + ": " +
					StringUtils.abbreviate(e.getMessage(), 200));
				continue;
			}
			handler.start();
			plugin.listeners.invoke().connected(handler, getConnectMode(), acceptor);
			return handler;
		}
	}

	public void close() {
		try {
			socket.close();
		}
		catch (IOException e) {
			Msg.error("Error closing TraceRmi service", e);
		}
	}

	public SocketAddress getAddress() {
		ServerSocket socket = this.socket;
		if (socket == null) {
			return null;
		}
		return socket.getLocalSocketAddress();
	}
}
