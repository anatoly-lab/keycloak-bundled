<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('code'); section>
<!-- template: email-code-code.ftl -->

    <#if section = "header">
        ${msg("emailCodeCodeTitle")}
    <#elseif section = "form">
        <div id="kc-form">
            <div id="kc-form-wrapper">
                <#-- not a msg() argument: msg() would expand a ${...} typed into the address -->
                <p><strong id="kc-email-code-address">${emailCodeEmail}</strong></p>
                <p>${msg("emailCodeSent")}</p>
                <form id="kc-email-code-code-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post">
                    <@field.input name="code" label=msg("emailCodeCodeLabel") autofocus=true autocomplete="one-time-code" />
                    <@buttons.loginButton />
                </form>
                <form id="kc-email-code-resend-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
                    <input type="hidden" name="resend" value="true">
                    <@buttons.button id="kc-email-code-resend" name="resendButton" label="emailCodeResend" type="secondary" />
                </form>
                <form id="kc-email-code-change-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
                    <input type="hidden" name="changeEmail" value="true">
                    <@buttons.button id="kc-email-code-change" name="changeEmailButton" label="emailCodeChangeEmail" type="secondary" />
                </form>
            </div>
        </div>
    </#if>

</@layout.registrationLayout>
