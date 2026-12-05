@0xc2f667b88e309a14;
using Outbound = import "outbound-http-session.capnp";
using Grain = import "grain.capnp";
interface PersistentSession extends(Outbound.OutboundHttpSession, Grain.AppPersistent(Text)) {}
