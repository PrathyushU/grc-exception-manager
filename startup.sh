#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================"
echo "  GRC Exception Manager - Société Générale "
echo "============================================"

# Install dependencies
echo "→ Installing Python dependencies..."
pip3 install -q -r requirements.txt

# Generate sample data if not present
if [ ! -f "sample_data/exception_registry.csv" ]; then
  echo "→ Generating sample data..."
  python3 generate_data.py
fi

# Kill any existing backend on 5050
lsof -ti:5050 | xargs kill -9 2>/dev/null || true

# Start backend
echo "→ Starting Flask backend on http://localhost:5050 ..."
cd backend
python3 app.py &
BACKEND_PID=$!
cd ..

# Wait for backend to be ready
echo -n "→ Waiting for backend"
for i in {1..15}; do
  sleep 1
  if curl -s http://localhost:5050/api/health > /dev/null 2>&1; then
    echo " ✓"
    break
  fi
  echo -n "."
done

# Start frontend
echo "→ Starting frontend on http://localhost:3001 ..."
python3 -m http.server 3001 --directory frontend &
FRONTEND_PID=$!

echo ""
echo "============================================"
echo "  ✅ GRC Exception Manager is running!"
echo ""
echo "  Dashboard : http://localhost:3001"
echo "  API       : http://localhost:5050"
echo "  API Docs  : http://localhost:5050/api/docs"
echo "============================================"
echo ""
echo "Press Ctrl+C to stop."

trap "kill $BACKEND_PID $FRONTEND_PID 2>/dev/null; echo 'Stopped.'" EXIT
wait
