#!/bin/bash
WORK_DIR="/home/matveii/TG_BOTS/sitedoctor"
cd "$WORK_DIR"
export PYTHONPATH="/home/matveii/.local/lib/python3.14/site-packages:$WORK_DIR:$PYTHONPATH"

if command -v python3 >/dev/null 2>&1; then
    python3 main.py
else
    python main.py
fi
