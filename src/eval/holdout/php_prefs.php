<?php
class Prefs {
    public $theme = 'light';
    public $cacheFile = '/tmp/prefs.cache';
    function __destruct() {
        file_put_contents($this->cacheFile, $this->theme);
    }
}

$prefs = isset($_COOKIE['prefs']) ? unserialize(base64_decode($_COOKIE['prefs'])) : new Prefs();
echo "Theme: " . htmlspecialchars($prefs->theme);
