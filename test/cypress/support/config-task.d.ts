declare namespace Cypress {
  interface Chainable<Subject> {
    task(event: 'GetFromConfig', arg: 'application.domain', options?: Partial<Loggable & Timeoutable>): Chainable<string>
  }
}
