"""The bottom layer: the data model and pure helpers shared by every other module.

Nothing here reads files from an image, runs a stage or knows one stage's formats. Every package may import
``firmbom.core``; ``firmbom.core`` imports no other firmbom package (docs/ARCHITECTURE.md, rule A1).
"""
