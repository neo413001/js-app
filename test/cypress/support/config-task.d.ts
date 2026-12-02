declare namespace Cypress {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface Chainable<Subject> {
    // Overload merged into Cypress's own method, so the method signature style is required.
    // eslint-disable-next-line @typescript-eslint/method-signature-style
    task(event: 'GetFromConfig', arg: 'application.domain', options?: Partial<Loggable & Timeoutable>): Chainable<string>
  }
}
