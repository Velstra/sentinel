# Sentinel 1.1.0 release notes

<!-- Draft. Add one paragraph: what kind of release this is. -->

Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/main/CHANGELOG.md); this page
says what an operator has to know **before** upgrading.

## Before you upgrade

- **Certificates without a subject alternative name need a new issue.** Sentinel no
  longer connects to a server whose certificate names its host only in the common
  name. This concerns HTTPS servers of your own that the box contacts: the fleet
  controller, webhooks, address lists, an update mirror and dynamic DNS. To check one:

  ```sh
  openssl s_client -connect mirror.example.com:443 </dev/null 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName
  ```

  If the host is missing in the answer, issue the certificate again with the name.
  A certificate of Sentinel's own CA (`pki certificate`) is not issued again by the
  upgrade. If it has no `subject-alt-name`, set up one under a new name and use that:

  ```text
  set pki certificate vpn-2027 ca lab-ca
  set pki certificate vpn-2027 common-name vpn.example.com
  set pki certificate vpn-2027 usage server
  ```

<!-- Open: the other steps of 1.1.0. -->

## Known limitations

<!-- Open: the other limits of 1.1.0. -->
