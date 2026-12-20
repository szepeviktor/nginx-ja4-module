"""HTTP/3 test client, retaining the ClientHello actually serialized by aioquic."""
import asyncio
import ssl
from unittest.mock import patch

from aioquic import tls
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.pending = {}

    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if not isinstance(item, (HeadersReceived, DataReceived)):
                continue
            if item.stream_id not in self.pending:
                continue
            future, headers, body = self.pending[item.stream_id]
            if isinstance(item, HeadersReceived):
                headers.update((k.decode(), v.decode()) for k, v in item.headers)
            else:
                body.extend(item.data)
            if item.stream_ended and not future.done():
                future.set_result((headers, bytes(body)))

    async def get(self, authority='localhost'):
        stream = self._quic.get_next_available_stream_id()
        future = asyncio.get_running_loop().create_future()
        self.pending[stream] = (future, {}, bytearray())
        self.http.send_headers(stream, [(b':method', b'GET'), (b':scheme', b'https'),
                                       (b':authority', authority.encode()),
                                       (b':path', b'/')], end_stream=True)
        self.transmit()
        try:
            return await asyncio.wait_for(future, 5)
        finally:
            del self.pending[stream]


async def exchange(port, hostname='localhost', ticket=None, tickets=None, streams=2,
                   extra_extensions=()):
    hellos = []
    original = tls.push_client_hello

    def capture(buffer, hello):
        start = buffer.tell()
        with patch.object(hello, 'other_extensions',
                          [*hello.other_extensions, *extra_extensions]):
            original(buffer, hello)
        hellos.append(buffer.data_slice(start, buffer.tell()))

    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                      verify_mode=ssl.CERT_NONE,
                                      server_name=hostname, session_ticket=ticket)
    with patch.object(tls, 'push_client_hello', capture):
        async with connect('127.0.0.1', port, configuration=configuration,
                           create_protocol=H3Client,
                           session_ticket_handler=tickets.append if tickets is not None else None) as client:
            authority = hostname or 'localhost'
            replies = await asyncio.gather(*(client.get(authority) for _ in range(streams)))
            # Another request after the first streams have completed.
            replies.append(await client.get(authority))
            return hellos[-1], replies, client._quic.tls.session_resumed


def fetch(*args, **kwargs):
    return asyncio.run(asyncio.wait_for(exchange(*args, **kwargs), 10))
