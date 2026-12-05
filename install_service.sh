#!/bin/bash
# SiteDoctor bot - service installation instructions
# Copy service file and enable

# 1. Copy service file
# sudo cp sitedoctor.service /etc/systemd/system/
# 2. Reload daemon
# sudo systemctl daemon-reload
# 3. Enable auto-start
# sudo systemctl enable sitedoctor
# 4. Start now
# sudo systemctl start sitedoctor
# 5. Check status
# sudo systemctl status sitedoctor

# For Windows environment (current):
# The bot runs continuously via the working Python executable.
# Use Task Scheduler or create a batch file for auto-start after reboot.
