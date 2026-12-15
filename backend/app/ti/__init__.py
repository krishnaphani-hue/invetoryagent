"""Threat-intelligence crew: this server's own replacement for the separate ATI app, driven by what is installed.

Designed from ATI's documented pipeline (feeds -> exploit hunting -> link classification -> risk score -> asset
correlation), written from scratch (ATI has no license: no code is copied). Where ATI harvests everything, the crew
harvests only for the products that are installed here.
"""
