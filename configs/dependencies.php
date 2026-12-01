<?php
return [
    \Engine\Auth\Config\Configurator::class => DI\create()->constructor('/../configs', 'auth', true)
];