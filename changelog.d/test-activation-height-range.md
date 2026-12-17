Fixed

- `test_activation_height=name@HEIGHT` refuses a height of 2147483647 or
  more, as Core's `-testactivationheight` does. A height of 4294967295
  was taken as "never active" by `getdeploymentinfo`, which hid the row,
  while blocks at that height would have enforced the rules.
