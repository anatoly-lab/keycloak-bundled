<#import "template.ftl" as layout>
<@layout.emailLayout>
${kcSanitize(msg("emailCodeBodyHtml", code, expiresInMinutes, realmName))?no_esc}
</@layout.emailLayout>
