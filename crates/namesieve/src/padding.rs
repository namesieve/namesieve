//! EDNS padding (RFC 7830, RFC 8467): the size of a message on DoT does not show the name.

use crate::cache::Answer;
use hickory_server::net::xfer::Protocol;
use hickory_server::proto::op::{Edns, Metadata};
use hickory_server::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::proto::serialize::binary::BinEncoder;
use hickory_server::server::Request;
use hickory_server::zone_handler::MessageResponseBuilder;

/// Block size of a reply on DoT (RFC 8467).
const REPLY_BLOCK: usize = 468;
/// Block size of a query to a DoT server (RFC 8467).
pub const QUERY_BLOCK: usize = 128;
/// The code of the padding option.
const PADDING: u16 = 12;
/// The size of the header of an option.
const OPTION_HEADER: usize = 4;

/// The data of a padding option that makes a message of `size` bytes a multiple of `block`.
/// The message has no padding option yet. `None` if the size is a multiple already.
pub fn option(size: usize, block: usize) -> Option<EdnsOption> {
    let length = (!size.is_multiple_of(block)).then(|| (block - (size + OPTION_HEADER) % block) % block)?;
    Some(EdnsOption::Unknown(PADDING, vec![0; length]))
}

/// Pad a reply on DoT, if the query has the padding option. The size comes from a trial
/// encoding of the same reply.
pub fn pad_reply(edns: &mut Edns, request: &Request, metadata: Metadata, answer: &Answer) {
    let asked = request.edns.as_ref().and_then(|client| client.option(EdnsCode::Padding));
    if request.protocol() != Protocol::Tls || asked.is_none() {
        return;
    }
    let mut builder = MessageResponseBuilder::from_message_request(request);
    builder.edns(edns);
    let response = builder.build(metadata, &answer.answers, &answer.authorities, [], []);
    let mut bytes = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_max_size(u16::MAX);
    if response.destructive_emit(&mut encoder).is_err() {
        return;
    }
    if let Some(padding) = option(bytes.len(), REPLY_BLOCK) {
        edns.options_mut().insert(padding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_makes_a_multiple_of_the_block() {
        for size in 1..2000 {
            let total = match option(size, REPLY_BLOCK) {
                None => size,
                Some(EdnsOption::Unknown(PADDING, data)) => size + OPTION_HEADER + data.len(),
                Some(_) => unreachable!(),
            };
            assert_eq!(total % REPLY_BLOCK, 0, "size {size}");
            assert!(total - size < 2 * REPLY_BLOCK);
        }
    }

    #[test]
    fn a_multiple_gets_no_padding() {
        assert!(option(468, 468).is_none() && option(936, 468).is_none());
        // The header of the option has 4 bytes.
        assert_eq!(option(464, 468), Some(EdnsOption::Unknown(PADDING, Vec::new())));
        assert_eq!(option(467, 468), Some(EdnsOption::Unknown(PADDING, vec![0; 465])));
    }
}
