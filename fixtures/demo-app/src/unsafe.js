import { template } from 'lodash';

export function render(input) {
  return template(input)({ name: 'reach' });
}
