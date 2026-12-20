<?php
// Prefix only the two runtime packages in the distribution, leaving source checkouts untouched.
if (PHP_SAPI !== 'cli') exit;
foreach (array_slice($argv, 1) as $file) {
    $output = '';
    $namespace = false;
    foreach (PhpToken::tokenize(file_get_contents($file), TOKEN_PARSE) as $token) {
        $text = $token->text;
        if ($token->is([T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED]) || ($namespace && $token->is(T_STRING))) {
            $text = preg_replace_callback('~^(\\\\?)(AIWAF|PhpParser)(?=\\\\|$)~', static fn($m) => $m[1].'AiwafWpVendor\\'.$m[2], $text);
        } elseif ($token->is(T_CONSTANT_ENCAPSED_STRING)) {
            foreach (['AIWAF', 'PhpParser'] as $name) {
                foreach (['', '\\', '\\\\'] as $lead) {
                    $start = $text[0] . $lead . $name . '\\';
                    if (str_starts_with($text, $start)) {
                        $text = $text[0] . $lead . 'AiwafWpVendor\\\\' . substr($text, strlen($lead) + 1);
                        break;
                    }
                }
            }
        }
        if (!$token->isIgnorable()) $namespace = $token->is(T_NAMESPACE);
        $output .= $text;
    }
    file_put_contents($file, $output);
}
