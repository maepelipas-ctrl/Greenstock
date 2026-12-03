# GreenStock Security Checklist

## Authentication
- [ ] Verify registration validation
- [ ] Verify password hashing
- [ ] Verify email OTP expiration
- [ ] Verify password recovery authorization
- [ ] Verify progressive login lockouts

## Application Security
- [ ] Verify CSRF protection
- [ ] Verify CAPTCHA validation
- [ ] Verify 15-minute idle session timeout
- [ ] Verify logout session invalidation
- [ ] Verify role-based access restrictions

## Database and Privacy
- [ ] Verify restricted access to sensitive information
- [ ] Verify security activity logging
- [ ] Verify secure handling of encryption keys
- [ ] Verify database backup procedures

## Deployment
- [ ] Keep .env outside version control
- [ ] Protect credentials and test accounts
- [ ] Disable Flask debug mode in production
