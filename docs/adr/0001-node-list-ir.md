# IR is a node list, not a client config

The intermediate representation is a `Profile` — an ordered list of `Proxy`s with minimal metadata — rather than any client's full config document. Grouping, rules, and DNS live in a separate **Template** layer that an emitted config is filled into, which keeps conversion independent of any one client's schema and lets the same `Profile` target both Clash and sing-box.
