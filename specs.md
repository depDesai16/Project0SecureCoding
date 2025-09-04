# Project 0 - Secure Login Pretest

## Analysis:
- Created a simple login page using Flask
- Username: *admin*
- Password: *password123*
- Uses session based authentication
- HTML templates styled with Bootstrap

## How it works
- User enters username and password on */login*
- Creds are checked against stored values
- If correct, it reroutes to */dashboard*
- If wrong, it displays an error message

-------------

### Attacks:
- Brute force
- SQL Injections
- Cross-site scripting
- Session Hijacking
- MITM
- Password Storage Method
- Cross-site Request Forgery
- Error Message Details

### Defense:
- Strong passwords/Hash/Hash+salt
- Limit password attempts (or go the fun route)
- Rotate session IDs and/or set reasonable session times
- Uses HTTPS (duh)
- Use CSRF tokens
- Use generic error messages



