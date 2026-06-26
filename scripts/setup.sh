#!/bin/bash
# FirstCitizens National Bank GRC Simulation Setup
# DISCLAIMER: Fictional simulation for training purposes only.
echo "Setting up FCNB GRC Simulation environment..."
pip install -r requirements.txt
mkdir -p reports
echo "Setup complete. Run: python scripts/run_simulation.py --scenario full"
