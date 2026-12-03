# GreenStock Developer Guide

## Requirements
- Python
- MariaDB
- XAMPP
- Dependencies listed in requirements.txt

## Setup
1. Create and activate a Python virtual environment.
2. Install dependencies using pip install -r requirements.txt.
3. Configure the required environment variables locally.
4. Start MariaDB.
5. Run the Flask application.

## Testing
Run:

python -m unittest discover -s tests -v

## Security
Never commit .env files, passwords, private database exports, or test-account credentials.

## Git Workflow
Commit tested improvements with descriptive messages.
