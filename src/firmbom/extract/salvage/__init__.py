"""Salvage: find known formats hidden behind unknown headers, transformations and damage.

The engine calls into this package for bytes that nothing explained. Every step is bounded, accepts a result only
when a handler's own probe (or a checksum) validates it, and records what it did in node meta.
"""
