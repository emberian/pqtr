//! An encrypted mempool in the shape of G. Herold's sketch (ethresear.ch
//! topic 26040), with committed per-slot ML-KEM schedules in place of
//! threshold IBE. A toy: a block tree with forks, tickets, a payload
//! timeliness committee, the `etx_seen` bitfield, a release committee and
//! a circuit breaker. See REPORT.md beside this crate.
//!
//! Six ways to bind a ciphertext to a fork are built:
//! * [slot]: keys per (slot of the ticket block, ticket index), committed
//!   ahead; a member releases the cover of the seen tickets.
//! * [ticketbound]: keys per ticket, fetched from each member when the
//!   ticket is made; a member releases one seed per seen ticket.
//! * [shares]: the committed keys of [slot], but a member decapsulates the
//!   one ciphertext on record and releases a pad bound to it.
//! * [private]: the committed keys of [slot] carry a symmetric key per
//!   member and context, point to point; the public ciphertext holds 32
//!   bytes per member, and a member releases the symmetric key.
//! * [slot] with [slot::Member::indexed]: keys per (slot, symbol), and each
//!   member's key for a block is the symbol of a Reed–Solomon codeword of
//!   the block hash at its position; two blocks of one slot share at most
//!   k − 1 members' keys, so the twin stays closed without a rule.
//! * [srpw_mempool]: Construction S lattice TIBE with sum-of-3-ternaries mask,
//!   Reed–Solomon challenge code, Row (ii) directory-free validator
//!   verification (32-byte per-validator epoch roots, 0 bytes and 0 consumed
//!   pairs on empty slots, Merkle column openings only for silent members),
//!   and prepaid-gas 1-keyset-per-slot `Void` dispute settlement; with the compact
//!   adaptive-opening wrap mode, a directory-holding validator that takes a key set or a
//!   succinct proof for the void tickets, and the chain rules of [srpw_rules] (the
//!   bitfield in the next slot or a refund, two batches after a rejected payload, and
//!   refusals that count only where they were made).
#![forbid(unsafe_code)]
pub mod chain;
pub mod private;
pub mod shares;
pub mod slot;
pub mod srpw_mempool;
pub mod srpw_rules;
pub mod ticketbound;
