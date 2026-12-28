# Regression script for ENet over DTLS: the datagram ENet offers while the handshake is running
# must be sent when the handshake ends, not dropped until ENet's 500 ms resend.
# Run: <godot> --headless --script modules/enet/tests/test_enet_dtls_connect.gd
# Exit code 0 means every check passed. The handshake failure cases print expected TLS errors.
extends SceneTree

# A loopback connect takes a few service rounds. ENet cannot resend before 500 ms, so a connect
# that needs that resend uses up every round. Slowness does not add rounds to a fixed build.
const PROMPT_ROUNDS := 100
# Only guards against a hang in the cases that wait for ENet or DTLS retransmission.
const HANG_GUARD_MSEC := 30000

var _failures := 0
var _key_a: CryptoKey
var _cert_a: X509Certificate
var _key_b: CryptoKey
var _cert_b: X509Certificate


class Link:
	var server := ENetConnection.new()
	var client := ENetConnection.new()
	var client_peer: ENetPacketPeer
	var server_connect_data: Array[int] = []
	var server_received: Array[PackedByteArray] = []
	var client_connected := false
	var client_errors := 0

	func pump() -> void:
		var event: Array = client.service(0)
		if event[0] == ENetConnection.EVENT_CONNECT:
			client_connected = true
		elif event[0] == ENetConnection.EVENT_ERROR:
			client_errors += 1
		event = server.service(0)
		if event[0] == ENetConnection.EVENT_CONNECT:
			var data: int = event[2]
			server_connect_data.append(data)
		elif event[0] == ENetConnection.EVENT_RECEIVE:
			var peer: ENetPacketPeer = event[1]
			server_received.append(peer.get_packet())
		OS.delay_usec(1000)

	func is_connected_both_ways() -> bool:
		return client_connected and not server_connect_data.is_empty()

	func close() -> void:
		client.destroy()
		server.destroy()


func _initialize() -> void:
	var crypto := Crypto.new()
	_key_a = crypto.generate_rsa(2048)
	_cert_a = crypto.generate_self_signed_certificate(_key_a, "CN=localhost,O=Test,C=US")
	_key_b = crypto.generate_rsa(2048)
	_cert_b = crypto.generate_self_signed_certificate(_key_b, "CN=localhost,O=Test,C=US")

	_test_prompt_connect(false)
	_test_prompt_connect(true)
	_test_newest_connect_is_the_one_sent()
	_test_cancelled_connect_sends_nothing()
	_test_refused_then_allowed()
	_test_failed_handshake_then_retry()

	print("ENet DTLS connect: %d failed check(s)." % _failures)
	quit(0 if _failures == 0 else 1)


func _check(condition: bool, what: String) -> void:
	if not condition:
		_failures += 1
		printerr("FAIL: " + what)


func _open_server(link: Link, port: int, dtls: bool, key: CryptoKey, cert: X509Certificate) -> int:
	_check(link.server.create_host_bound("127.0.0.1", port, 4) == OK, "server host is created")
	if dtls:
		var options := TLSOptions.server(key, cert)
		_check(link.server.dtls_server_setup(options) == OK, "server DTLS setup succeeds")
	return link.server.get_local_port()


func _open_client(link: Link, port: int, dtls: bool, data: int) -> void:
	_check(link.client.create_host(1) == OK, "client host is created")
	if dtls:
		var options := TLSOptions.client(_cert_a)
		_check(link.client.dtls_client_setup("localhost", options) == OK, "client DTLS setup succeeds")
	link.client_peer = link.client.connect_to_host("127.0.0.1", port, 0, data)


func _pump_rounds(link: Link, rounds: int) -> int:
	for round_index in rounds:
		link.pump()
		if link.is_connected_both_ways():
			return round_index + 1
	return -1


func _pump_until_connected(link: Link) -> bool:
	var deadline := Time.get_ticks_msec() + HANG_GUARD_MSEC
	while not link.is_connected_both_ways() and Time.get_ticks_msec() < deadline:
		link.pump()
	return link.is_connected_both_ways()


func _check_delivery(link: Link, label: String) -> void:
	var payload := PackedByteArray([1, 2, 3, 4])
	link.client_peer.send(0, payload, ENetPacketPeer.FLAG_RELIABLE)
	var deadline := Time.get_ticks_msec() + HANG_GUARD_MSEC
	while link.server_received.is_empty() and Time.get_ticks_msec() < deadline:
		link.pump()
	_check(link.server_received == [payload], label + ": data arrives once, unchanged")


func _test_prompt_connect(dtls: bool) -> void:
	var label := "DTLS connect" if dtls else "plain connect"
	var link := Link.new()
	var port := _open_server(link, 0, dtls, _key_a, _cert_a)
	var started := Time.get_ticks_usec()
	_open_client(link, port, dtls, 7)
	var rounds := _pump_rounds(link, PROMPT_ROUNDS)
	var elapsed_msec := (Time.get_ticks_usec() - started) / 1000.0
	var sent := link.client.pop_statistic(ENetConnection.HOST_TOTAL_SENT_PACKETS)
	print("%s: rounds=%d time=%.1f ms client_sends=%d" % [label, rounds, elapsed_msec, sent])
	_check(rounds > 0, label + ": completes without waiting for ENet to resend")
	if _pump_until_connected(link):
		_check(link.server_connect_data == [7], label + ": the server sees one connect")
		_check_delivery(link, label)
	else:
		_check(false, label + ": connects at all")
	link.close()


# A peer reset during the handshake and a new connect: only the new request reaches the server.
func _test_newest_connect_is_the_one_sent() -> void:
	var link := Link.new()
	var port := _open_server(link, 0, true, _key_a, _cert_a)
	_open_client(link, port, true, 1)
	link.client.flush()
	link.client_peer.reset()
	# ENetConnection drops the reset peer only when serviced. The server is not serviced here,
	# so the handshake stays unfinished.
	link.client.service(0)
	link.client_peer = link.client.connect_to_host("127.0.0.1", port, 0, 2)
	link.client.flush()
	_check(_pump_until_connected(link), "replaced connect: connects")
	_pump_rounds(link, PROMPT_ROUNDS)
	_check(link.server_connect_data == [2], "replaced connect: the abandoned request is not sent")
	link.close()


# A peer reset during the handshake, with no new connect: nothing reaches the server's ENet host.
func _test_cancelled_connect_sends_nothing() -> void:
	var link := Link.new()
	var port := _open_server(link, 0, true, _key_a, _cert_a)
	_open_client(link, port, true, 5)
	link.client.flush()
	link.client_peer.reset()
	# Several times the rounds a whole connect may take, so the handshake has ended.
	for round_index in PROMPT_ROUNDS * 3:
		link.pump()
	_check(link.server_connect_data.is_empty(), "cancelled connect: the server sees no connect")
	# The server raises a connect event only once the client answers, so also count datagrams.
	var received := link.server.pop_statistic(ENetConnection.HOST_TOTAL_RECEIVED_PACKETS)
	_check(received == 0, "cancelled connect: the server receives no ENet datagram")
	link.close()


func _test_refused_then_allowed() -> void:
	var link := Link.new()
	var port := _open_server(link, 0, true, _key_a, _cert_a)
	link.server.refuse_new_connections(true)
	_open_client(link, port, true, 3)
	# Longer than ENet's first resend, so a second datagram is offered during the handshake.
	var refused_until := Time.get_ticks_msec() + 700
	while Time.get_ticks_msec() < refused_until:
		link.pump()
	_check(not link.client_connected and link.server_connect_data.is_empty(), "refused: no connect")
	link.server.refuse_new_connections(false)
	_check(_pump_until_connected(link), "refused then allowed: connects")
	_check(link.server_connect_data == [3], "refused then allowed: the server sees one connect")
	_check_delivery(link, "refused then allowed")
	link.close()


# The first server presents a certificate the client does not trust; a trusted one replaces it.
func _test_failed_handshake_then_retry() -> void:
	var link := Link.new()
	var port := _open_server(link, 0, true, _key_b, _cert_b)
	_open_client(link, port, true, 4)
	var deadline := Time.get_ticks_msec() + HANG_GUARD_MSEC
	while link.client_errors == 0 and Time.get_ticks_msec() < deadline:
		link.pump()
	_check(link.client_errors > 0, "untrusted server: the client reports an error")
	_check(not link.client_connected and link.server_connect_data.is_empty(), "untrusted server: no connect")
	link.server.destroy()
	_open_server(link, port, true, _key_a, _cert_a)
	_check(_pump_until_connected(link), "retry after failure: connects")
	_pump_rounds(link, PROMPT_ROUNDS)
	_check(link.server_connect_data == [4], "retry after failure: the server sees one connect")
	_check_delivery(link, "retry after failure")
	link.close()
