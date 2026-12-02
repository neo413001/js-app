/*
 * Copyright (c) 2014-2023 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai = require('chai')
import sinon = require('sinon')
const expect = chai.expect

describe('insecurity', () => {
  const security = require('../../lib/insecurity')

  describe('cutOffPoisonNullByte', () => {
    it('returns string unchanged if it contains no null byte', () => {
      expect(security.cutOffPoisonNullByte('file.exe.pdf')).to.equal('file.exe.pdf')
    })

    it('returns string up to null byte', () => {
      expect(security.cutOffPoisonNullByte('file.exe%00.pdf')).to.equal('file.exe')
    })
  })

  describe('userEmailFrom', () => {
    it('returns content of "x-user-email" header if present', () => {
      expect(security.userEmailFrom({ headers: { 'x-user-email': 'test@bla.blubb' } })).to.equal('test@bla.blubb')
    })

    it('returns undefined if header "x-user-email" is not present', () => {
      expect(security.userEmailFrom({ headers: {} })).to.equal(undefined)
      expect(security.userEmailFrom({})).to.equal(undefined)
    })
  })

  describe('generateCoupon', () => {
    const z85 = require('z85')

    it('returns base85-encoded month, year and discount as coupon code', () => {
      const coupon = security.generateCoupon(20, new Date('1980-01-02'))
      expect(coupon).to.equal('n<MiifFb4l')
      expect(z85.decode(coupon).toString()).to.equal('JAN80-20')
    })

    it('uses current month and year if not specified', () => {
      const coupon = security.generateCoupon(20)
      expect(coupon).to.equal(security.generateCoupon(20, new Date()))
    })

    it('does not encode day of month or time into coupon code', () => {
      const coupon = security.generateCoupon(10, new Date('December 01, 1999'))
      expect(coupon).to.equal(security.generateCoupon(10, new Date('December 01, 1999 01:00:00')))
      expect(coupon).to.equal(security.generateCoupon(10, new Date('December 02, 1999')))
      expect(coupon).to.equal(security.generateCoupon(10, new Date('December 31, 1999 23:59:59')))
    })
  })

  describe('discountFromCoupon', () => {
    const z85 = require('z85')

    it('returns undefined when not passing in a coupon code', () => {
      expect(security.discountFromCoupon(undefined)).to.equal(undefined)
      expect(security.discountFromCoupon(null)).to.equal(undefined)
    })

    it('returns undefined for malformed coupon code', () => {
      expect(security.discountFromCoupon('')).to.equal(undefined)
      expect(security.discountFromCoupon('x')).to.equal(undefined)
      expect(security.discountFromCoupon('___')).to.equal(undefined)
    })

    it('returns undefined for coupon code not according to expected pattern', () => {
      expect(security.discountFromCoupon(z85.encode('Test'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('XXX00-10'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('DEC18-999'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('DEC18-1'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('DEC2018-10'))).to.equal(undefined)
    })

    it('returns undefined for expired coupon code', () => {
      expect(security.discountFromCoupon(z85.encode('SEP14-50'))).to.equal(undefined)
    })

    it('returns discount from valid coupon code', () => {
      expect(security.discountFromCoupon(security.generateCoupon('05'))).to.equal(5)
      expect(security.discountFromCoupon(security.generateCoupon(10))).to.equal(10)
      expect(security.discountFromCoupon(security.generateCoupon(99))).to.equal(99)
    })
  })

  describe('authenticatedUsers', () => {
    it('returns user by associated token', () => {
      security.authenticatedUsers.put('11111', { data: { id: 1 } })

      expect(security.authenticatedUsers.get('11111')).to.deep.equal({ data: { id: 1 } })
    })

    it('returns undefined if no token is passed in', () => {
      expect(security.authenticatedUsers.get(undefined)).to.equal(undefined)
      expect(security.authenticatedUsers.get(null)).to.equal(undefined)
    })

    it('returns token by associated user', () => {
      security.authenticatedUsers.put('11111', { data: { id: 1 } })

      expect(security.authenticatedUsers.tokenOf({ id: 1 })).to.equal('11111')
    })

    it('returns undefined if no user is passed in', () => {
      expect(security.authenticatedUsers.tokenOf(undefined)).to.equal(undefined)
      expect(security.authenticatedUsers.tokenOf(null)).to.equal(undefined)
    })

    it('returns user by associated token from request', () => {
      security.authenticatedUsers.put('11111', { data: { id: 1 } })

      expect(security.authenticatedUsers.from({ headers: { authorization: 'Bearer 11111' } })).to.deep.equal({ data: { id: 1 } })
    })

    it('returns undefined if no token is present in request', () => {
      expect(security.authenticatedUsers.from({ headers: {} })).to.equal(undefined)
      expect(security.authenticatedUsers.from({})).to.equal(undefined)
    })
  })

  describe('sanitizeHtml', () => {
    it('handles empty inputs by returning their string representation', () => {
      expect(security.sanitizeHtml()).to.equal('undefined')
      expect(security.sanitizeHtml(undefined)).to.equal('undefined')
      expect(security.sanitizeHtml(null)).to.equal('null')
      expect(security.sanitizeHtml('')).to.equal('')
    })

    it('returns input unchanged for plain text input', () => {
      expect(security.sanitizeHtml('This application is horrible!')).to.equal('This application is horrible!')
    })

    it('returns input unchanged for HTML input with only harmless text formatting', () => {
      expect(security.sanitizeHtml('<strong>This</strong> application <em>is horrible</em>!')).to.equal('<strong>This</strong> application <em>is horrible</em>!')
    })

    it('returns input unchanged for HTML input with only harmless links', () => {
      expect(security.sanitizeHtml('<a href="bla.blubb">Please see here for details!</a>')).to.equal('<a href="bla.blubb">Please see here for details!</a>')
    })

    it('removes all Javascript from HTML input', () => {
      expect(security.sanitizeHtml('Sani<script>alert("ScriptXSS")</script>tizedScript')).to.equal('SanitizedScript')
      expect(security.sanitizeHtml('Sani<img src="alert("ImageXSS")"/>tizedImage')).to.equal('SanitizedImage')
      expect(security.sanitizeHtml('Sani<iframe src="alert("IFrameXSS")"></iframe>tizedIFrame')).to.equal('SanitizedIFrame')
    })

    it('can be bypassed by exploiting lack of recursive sanitization', () => {
      expect(security.sanitizeHtml('<<script>Foo</script>iframe src="javascript:alert(`xss`)">')).to.equal('<iframe src="javascript:alert(`xss`)">')
    })
  })

  describe('sanitizeLegacy', () => {
    it('returns empty string for undefined input', () => {
      expect(security.sanitizeLegacy()).to.equal('')
      expect(security.sanitizeLegacy(undefined)).to.equal('')
    })

    it('returns input unchanged for plain text input', () => {
      expect(security.sanitizeLegacy('bkimminich')).to.equal('bkimminich')
      expect(security.sanitizeLegacy('Kosh III.')).to.equal('Kosh III.')
    })

    it('removes all opening tags and subsequent character from HTML input', () => {
      expect(security.sanitizeLegacy('<h1>Hello</h1>')).to.equal('ello</h1>')
      expect(security.sanitizeLegacy('<img src="test">')).to.equal('rc="test">')
    })

    it('can be bypassed to allow working HTML payload to be returned', () => {
      expect(security.sanitizeLegacy('<<a|ascript>alert(`xss`)</script>')).to.equal('<script>alert(`xss`)</script>')
    })
  })

  describe('sanitizeSecure', () => {
    it('handles empty inputs by returning their string representation', () => {
      expect(security.sanitizeSecure()).to.equal('undefined')
      expect(security.sanitizeSecure(undefined)).to.equal('undefined')
      expect(security.sanitizeSecure(null)).to.equal('null')
      expect(security.sanitizeSecure('')).to.equal('')
    })

    it('returns input unchanged for plain text input', () => {
      expect(security.sanitizeSecure('This application is horrible!')).to.equal('This application is horrible!')
    })

    it('returns input unchanged for HTML input with only harmless text formatting', () => {
      expect(security.sanitizeSecure('<strong>This</strong> application <em>is horrible</em>!')).to.equal('<strong>This</strong> application <em>is horrible</em>!')
    })

    it('returns input unchanged for HTML input with only harmless links', () => {
      expect(security.sanitizeSecure('<a href="bla.blubb">Please see here for details!</a>')).to.equal('<a href="bla.blubb">Please see here for details!</a>')
    })

    it('removes all Javascript from HTML input', () => {
      expect(security.sanitizeSecure('Sani<script>alert("ScriptXSS")</script>tizedScript')).to.equal('SanitizedScript')
      expect(security.sanitizeSecure('Sani<img src="alert("ImageXSS")"/>tizedImage')).to.equal('SanitizedImage')
      expect(security.sanitizeSecure('Sani<iframe src="alert("IFrameXSS")"></iframe>tizedIFrame')).to.equal('SanitizedIFrame')
    })

    it('cannot be bypassed by exploiting lack of recursive sanitization', () => {
      expect(security.sanitizeSecure('Bla<<script>Foo</script>iframe src="javascript:alert(`xss`)">Blubb')).to.equal('BlaBlubb')
    })
  })

  describe('hash', () => {
    it('throws type error for for undefined input', () => {
      expect(() => security.hash()).to.throw(TypeError)
    })

    it('returns MD5 hash for any input string', () => {
      expect(security.hash('admin123')).to.equal('0192023a7bbd73250516f069df18b500')
      expect(security.hash('password')).to.equal('5f4dcc3b5aa765d61d8327deb882cf99')
      expect(security.hash('')).to.equal('d41d8cd98f00b204e9800998ecf8427e')
    })
  })

  describe('hmac', () => {
    it('throws type error for for undefined input', () => {
      expect(() => security.hmac()).to.throw(TypeError)
    })

    it('returns SHA-256 HMAC with "pa4qacea4VK9t9nGv7yZtwmj" as salt any input string', () => {
      expect(security.hmac('admin123')).to.equal('6be13e2feeada221f29134db71c0ab0be0e27eccfc0fb436ba4096ba73aafb20')
      expect(security.hmac('password')).to.equal('da28fc4354f4a458508a461fbae364720c4249c27f10fccf68317fc4bf6531ed')
      expect(security.hmac('')).to.equal('f052179ec5894a2e79befa8060cfcb517f1e14f7f6222af854377b6481ae953e')
    })
  })

  // authorize() signs with the PRIVATE_KEY environment variable and verify() checks against
  // encryptionkeys/jwt.pub, so the two must be a matching RSA key pair (CI generates one per run).
  describe('token signing and verification', () => {
    const jws = require('jws')
    const { generateKeyPairSync } = require('crypto')
    const customerToken = () => security.authorize({ data: { id: 1, email: 'jim@juice-sh.op', role: 'customer' } })

    before(function () {
      if (!process.env.PRIVATE_KEY) {
        this.skip()
      }
    })

    it('issues a three-part token using the RS256 algorithm', () => {
      const parts: string[] = customerToken().split('.')

      expect(parts).to.have.lengthOf(3)
      expect(JSON.parse(Buffer.from(parts[0], 'base64').toString()).alg).to.equal('RS256')
    })

    it('issues tokens that verify against the published public key', () => {
      expect(security.verify(customerToken())).to.equal(true)
    })

    it('returns the signed payload when decoding a token', () => {
      const payload = security.decode(customerToken())

      expect(payload.data).to.deep.equal({ id: 1, email: 'jim@juice-sh.op', role: 'customer' })
    })

    it('rejects a token whose payload was altered after signing', () => {
      const [header, payload, signature] = customerToken().split('.')
      const forged = Buffer.from(JSON.stringify({ data: { id: 1, email: 'jim@juice-sh.op', role: 'admin' } })).toString('base64')

      expect(payload).to.not.equal(forged)
      expect(security.verify([header, forged, signature].join('.'))).to.equal(false)
    })

    it('rejects a token signed with a different private key', () => {
      const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'pkcs1', format: 'pem' } })
      const foreign = jws.sign({ header: { alg: 'RS256' }, payload: { data: { role: 'admin' } }, privateKey })

      expect(security.verify(foreign)).to.equal(false)
    })

    it('rejects a missing token', () => {
      expect(security.verify(undefined)).to.equal(false)
      expect(security.verify('')).to.equal(false)
    })
  })

  describe('role checks', () => {
    const bearer = (data: object) => ({ headers: { authorization: 'Bearer ' + security.authorize({ data }) }, body: {}, cookies: {} })
    const response = () => {
      const res: any = { json: sinon.spy() }
      res.status = sinon.stub().returns(res)
      return res
    }

    before(function () {
      if (!process.env.PRIVATE_KEY) {
        this.skip()
      }
    })

    describe('deluxeToken', () => {
      it('returns a 64-character hex digest for an email address', () => {
        expect(security.deluxeToken('jim@juice-sh.op')).to.match(/^[0-9a-f]{64}$/)
      })

      it('returns the same token for the same email and different tokens for different emails', () => {
        expect(security.deluxeToken('jim@juice-sh.op')).to.equal(security.deluxeToken('jim@juice-sh.op'))
        expect(security.deluxeToken('jim@juice-sh.op')).to.not.equal(security.deluxeToken('bender@juice-sh.op'))
      })
    })

    describe('isCustomer', () => {
      it('is true for a token with the customer role', () => {
        expect(security.isCustomer(bearer({ role: 'customer' }))).to.equal(true)
      })

      it('is false for other roles and for requests without a token', () => {
        expect(security.isCustomer(bearer({ role: 'accounting' }))).to.equal(false)
        expect(security.isCustomer({ headers: {} })).to.equal(false)
      })
    })

    describe('isDeluxe', () => {
      const email = 'jim@juice-sh.op'

      it('is true for the deluxe role with the deluxe token issued for that email', () => {
        expect(security.isDeluxe(bearer({ role: 'deluxe', email, deluxeToken: security.deluxeToken(email) }))).to.equal(true)
      })

      it('is false when the deluxe token was issued for a different email', () => {
        expect(security.isDeluxe(bearer({ role: 'deluxe', email, deluxeToken: security.deluxeToken('bender@juice-sh.op') }))).to.equal(false)
      })

      it('is false when the deluxe role has no deluxe token', () => {
        expect(Boolean(security.isDeluxe(bearer({ role: 'deluxe', email })))).to.equal(false)
      })

      it('is false for customers', () => {
        expect(Boolean(security.isDeluxe(bearer({ role: 'customer', email, deluxeToken: security.deluxeToken(email) })))).to.equal(false)
      })
    })

    describe('isAccounting', () => {
      it('lets a request with the accounting role through', () => {
        const next = sinon.spy()
        const res = response()

        security.isAccounting()(bearer({ role: 'accounting' }), res, next)

        expect(next.calledOnce).to.equal(true)
        expect(res.status.called).to.equal(false)
      })

      it('answers 403 for other roles', () => {
        const next = sinon.spy()
        const res = response()

        security.isAccounting()(bearer({ role: 'customer' }), res, next)

        expect(next.called).to.equal(false)
        expect(res.status.calledWith(403)).to.equal(true)
        expect(res.json.calledWith({ error: 'Malicious activity detected' })).to.equal(true)
      })

      it('answers 403 for requests without a token', () => {
        const next = sinon.spy()
        const res = response()

        security.isAccounting()({ headers: {} }, res, next)

        expect(next.called).to.equal(false)
        expect(res.status.calledWith(403)).to.equal(true)
      })
    })
  })

  describe('appendUserId', () => {
    const tokenFor = 'known-test-token'
    const response = () => {
      const res: any = { json: sinon.spy() }
      res.status = sinon.stub().returns(res)
      return res
    }

    afterEach(() => {
      Reflect.deleteProperty(security.authenticatedUsers.tokenMap, tokenFor)
      delete security.authenticatedUsers.idMap['42']
    })

    it('copies the ID of the authenticated user into the request body', () => {
      security.authenticatedUsers.put(tokenFor, { data: { id: 42 } })
      const req: any = { headers: { authorization: 'Bearer ' + tokenFor }, body: {} }
      const next = sinon.spy()

      security.appendUserId()(req, response(), next)

      expect(req.body.UserId).to.equal(42)
      expect(next.calledOnce).to.equal(true)
    })

    it('answers 401 for a token that does not belong to a logged-in user', () => {
      const req: any = { headers: { authorization: 'Bearer unknown-token' }, body: {} }
      const res = response()
      const next = sinon.spy()

      security.appendUserId()(req, res, next)

      expect(next.called).to.equal(false)
      expect(res.status.calledWith(401)).to.equal(true)
      expect(req.body.UserId).to.equal(undefined)
    })
  })

  describe('updateAuthenticatedUsers', () => {
    before(function () {
      if (!process.env.PRIVATE_KEY) {
        this.skip()
      }
    })

    it('registers a validly signed token and stores it as the token cookie', () => {
      const token = security.authorize({ data: { id: 7, email: 'update@juice-sh.op', role: 'customer' } })
      const req: any = { cookies: { token }, headers: {} }
      const res: any = { cookie: sinon.spy() }
      const next = sinon.spy()

      security.updateAuthenticatedUsers()(req, res, next)

      expect(next.calledOnce).to.equal(true)
      expect(security.authenticatedUsers.get(token).data.email).to.equal('update@juice-sh.op')
      expect(res.cookie.calledWith('token', token)).to.equal(true)

      Reflect.deleteProperty(security.authenticatedUsers.tokenMap, token)
      delete security.authenticatedUsers.idMap['7']
    })

    it('ignores a token that was not signed with the expected key', () => {
      const token = 'not.a.valid-token'
      const req: any = { cookies: { token }, headers: {} }
      const res: any = { cookie: sinon.spy() }
      const next = sinon.spy()

      security.updateAuthenticatedUsers()(req, res, next)

      expect(next.calledOnce).to.equal(true)
      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
      expect(res.cookie.called).to.equal(false)
    })
  })

  describe('isRedirectAllowed', () => {
    it('allows every URL on the allowlist', () => {
      expect(security.redirectAllowlist.size).to.be.greaterThan(0)
      for (const url of security.redirectAllowlist) {
        expect(security.isRedirectAllowed(url)).to.equal(true)
      }
    })

    it('rejects a URL that is not on the allowlist', () => {
      expect(security.isRedirectAllowed('https://example.com/some/page')).to.equal(false)
    })
  })

  describe('sanitizeFilename', () => {
    it('removes path separators from a filename', () => {
      const sanitized: string = security.sanitizeFilename('../../etc/passwd')

      expect(sanitized).to.not.include('/')
      expect(sanitized).to.not.include('\\')
    })

    it('leaves an ordinary filename unchanged', () => {
      expect(security.sanitizeFilename('invoice-2023.pdf')).to.equal('invoice-2023.pdf')
    })
  })

  describe('denyAll', () => {
    it('rejects a request without credentials', () => {
      const next = sinon.spy()

      security.denyAll()({ headers: {}, method: 'GET' }, {}, next)

      expect(next.calledOnce).to.equal(true)
      expect(next.firstCall.args[0].name).to.equal('UnauthorizedError')
    })
  })
})
