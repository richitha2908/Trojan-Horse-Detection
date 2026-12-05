# HARMLESS DEMO FILE FOR ACADEMIC VIVA PRESENTATION
# This script is never executed; it only contains benign test strings
# to demonstrate static pattern / string signature scanning.

def add(a, b):
    return a + b

# Simulated suspicious indicators for static analysis demonstration:
# simulated keylogger and reverse_shell test
SIMULATED_HOST = "127.0.0.1"
# socket.connect((SIMULATED_HOST, 4444))
# powershell -enc SGVsbG8=
# HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run

if __name__ == "__main__":
    print("Safe Calculator Demo: 2 + 2 =", add(2, 2))
