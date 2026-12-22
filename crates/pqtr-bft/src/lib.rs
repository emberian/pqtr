//! One consensus harness for every protocol of the workspace.
//!
//! [machine] is Algorithm 1 of Buchman, Kwon and Milosevic (arXiv
//! 1807.04938) for one height: a guard and an action per `upon` rule, over
//! a log of received messages. [node] runs it over many heights with signed
//! messages, a chain that records every vote, a signed RATIFY per validator
//! and height, and epochs. [sim] is a network whose schedule belongs to the
//! caller, and [script] reads schedules from text.
#![forbid(unsafe_code)]

pub mod chain;
pub mod codec;
pub mod evidence;
pub mod follow;
pub mod machine;
pub mod msg;
pub mod net;
pub mod node;
pub mod roster;
pub mod script;
pub mod sim;
